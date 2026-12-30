//! The inspected-cleartext (`http://`) plane.
//!
//! A client whose `http_proxy` points here sends an absolute-form request with no CONNECT, and an
//! `http://` allow rule may permit it. The same HTTP policy as the tunneled plane, on a connection
//! that was never encrypted.

use super::*;

/// Handle an **inspected-cleartext** (`http://`) request: the client sent an absolute-form request
/// (`GET http://host/path HTTP/1.1`) because its `http_proxy` points here, and an `http://` allow
/// rule may permit it. This is the plaintext sibling of the MITM path — the *same* HTTP policy (host
/// / port / path / method / the outbound-secret tripwire / the SSRF guard), but on a connection with
/// **no TLS**: no CONNECT tunnel, no leaf minted, no upstream certificate to validate, and — because
/// a bearer must never travel in the clear — **no credential injection** (a secret host can only be
/// an inspected-over-TLS `to`, so `egress::resolve_injections` is skipped entirely, not merely
/// trusted to return empty). Injection and *observation* part company here: this plane injects
/// nothing and still calls [`Credentials::observe_head`], because what it learns is what scopes that
/// value on every other plane. The request is forwarded to the origin server in **origin-form** with
/// the client's own `Host`, and the one response is streamed back. Every failure path is fail-closed
/// with the same [`write_refusal`] reason categories the MITM path uses, so the agent tells a policy
/// refusal from an unreachable host. `head_bytes` is the raw head (for the byte-exact secret
/// tripwire); `head` is its parse.
pub(super) fn handle_cleartext(
    mut client: UnixStream,
    head: &Head,
    head_bytes: &[u8],
    method: &str,
    target: &str,
    ctx: &ProxyCtx,
    who: &Who,
) -> io::Result<()> {
    // One credential state for the whole exchange: taken once here so the value injected and
    // the needle scanned for can never come from two different resolutions, even if a refresh
    // lands mid-request. A later exchange picks up the newer state.
    let creds = ctx.credentials.snapshot();
    let Some(AbsoluteForm {
        host,
        port,
        path,
        framing: Framing { body_len, .. },
    }) = admit_absolute_form(
        &mut client,
        ctx,
        Plane::Cleartext,
        &RawRequest {
            head,
            head_bytes,
            method,
            target,
        },
        &creds.needles,
    )?
    else {
        return Ok(());
    };

    // Asked once for the exchange, by the same function the other inspected planes ask
    // ([`CredentialSet::masks_reflection_for`]). A cleartext host *can* be an injection target: the
    // secret's own `to` rule is forced to `Layer::L7`, which keeps the bearer off this wire, but
    // nothing stops the policy from also carrying an `http://` rule for that same hostname — and a
    // host holding the credential from the TLS plane can reflect it into a cleartext response. It
    // decides two things that must agree: whether the response is scanned for a reflected
    // credential, and whether the request asks for a response the scan can read at all
    // (`Accept-Encoding: identity`).
    let masks_reflection = creds.masks_reflection_for(&host);

    // 5. The verdict — cleartext is strictly opt-in, so only an explicit `http://` allow rule permits
    //    it (`explain_clear` never consults the default action or parks; deny wins layer-agnostically).
    //    Evaluated against the effective policy, so an `http://` rule loaded live with `sbx net allow
    //    http://host --session` opens it too. The two denial shapes get distinct reasons, and the
    //    `denied-default` suggestion names the `http://` scheme and, past port 80, the port too
    //    (a bare `sbx net allow host` would add an https/443 rule that does not open the clear, and
    //    a scheme with no port would open 80 rather than the port that was refused) — spelled by the
    //    one shared [`rule_destination`], which the notification for this same refusal also reads.
    //    The deciding rule itself is the supervisor's to find again: it applies the SSRF guard with
    //    its own, below.
    let policy = effective_policy(ctx);
    match policy.explain_clear(&host, port, &path, method) {
        // A destination reserved for named programs (`[network.reserve]`) is refused to any other,
        // as on the encrypted planes.
        Decision::AllowedBy(_)
            if refused_by_reservation(
                ctx,
                who,
                crate::sandbox::control::Proto::Http,
                &host,
                port,
                Some(method),
                Some(&path),
            ) =>
        {
            return write_refusal(&mut client, "403 Forbidden", BY_MISMATCH, RESERVED_MESSAGE);
        }
        Decision::AllowedBy(_) => {}
        Decision::DeniedBy(_) => {
            ctx.outcome(
                crate::sandbox::control::Proto::Http,
                &host,
                port,
                Some(method),
                Some(&path),
                StatKind::Deny,
                "denied-by-rule",
            );
            return write_refusal(
                &mut client,
                "403 Forbidden",
                "denied-by-rule",
                "this request matches a deny rule in the network policy",
            );
        }
        // `DeniedDefault` (nothing opened it) — and, defensively, any verdict `explain_clear` does not
        // return (it never yields an allow-default or ask): all fail closed as a deny-default refusal.
        _ => {
            let method_denied = policy.method_denied_clear(&host, port, &path, method);
            let reason = if method_denied {
                "denied-method"
            } else {
                "denied-default"
            };
            ctx.outcome(
                crate::sandbox::control::Proto::Http,
                &host,
                port,
                Some(method),
                Some(&path),
                StatKind::Deny,
                reason,
            );
            if method_denied {
                return write_refusal(
                    &mut client,
                    "403 Forbidden",
                    "denied-method",
                    &format!(
                        "the `{method}` method is not permitted to `http://{host}:{port}` by the \
                         network policy"
                    ),
                );
            }
            return write_refusal(
                &mut client,
                "403 Forbidden",
                "denied-default",
                &format!(
                    "cleartext `http://{host}:{port}` is not allowed by the network policy. \
                     Allow it: {}",
                    ctx.allow_suggestion(crate::sandbox::control::Proto::Http, &host, port, method)
                ),
            );
        }
    }

    // 6. The supervisor's check: the verdict again from its own copy, then the resolution and the
    //    SSRF guard against its deciding rule (a private address, or one of this machine's own, is
    //    refused unless the `http://` rule names this exact host, and a metadata one always is), the
    //    refusal recorded where the answer comes in. A resolution failure for an allowed host is a
    //    clean 502, distinct from a refusal.
    let checked = match ctx.check(&super::link::Asked::clear(&host, port, method, &path)) {
        Ok(checked) => checked,
        Err(refusal) => {
            return write_refusal(
                &mut client,
                refusal.status_line(),
                refusal.tag(),
                &refusal.message(&host, port),
            );
        }
    };

    // 6b. Remember any credential the cage sent for itself, in the same place the other inspected
    //     planes put it: after the verdict (a refused request must not seed the scan set), after the
    //     outbound scan (a request is never refused by the value it just taught sbx), and after the
    //     SSRF guard, which is the last refusal before the wire. The names to exclude are empty here,
    //     and that is a property of this plane rather than a shortcut: it skips `matching_injection_ids`
    //     entirely because a bearer must not travel in the clear, so no header is being replaced and
    //     none has to be held back from observation.
    //
    //     This plane has to observe for the same reason it has to tripwire: what it learns protects
    //     the *other* planes. A token the cage sends here is already exposed on this hop, but until it
    //     is a needle, re-sending it over TLS to a different host is not refused. Learning it is what
    //     scopes it to the destination it was acquired on.
    ctx.credentials.observe_head(&head.headers, &[], &host);

    // 7. The plaintext upstream, which the supervisor opens to an address its check kept. No TLS and
    //    no certificate: an `http://` connection is cleartext by definition, and the empty netns +
    //    the allowlist are the boundary.
    let mut upstream = match ctx.connect(&checked.asked, Some(checked.id), 0) {
        Ok(opened) => opened.stream,
        Err(refusal) => {
            return write_refusal(
                &mut client,
                refusal.status_line(),
                refusal.tag(),
                &refusal.message(&host, port),
            );
        }
    };

    // The request is permitted and the upstream is up — record the one `allow` outcome here. A
    // credential in it is told by the reason, on every request that carries one: the rule opened the
    // host, and says nothing of what the cage sends there for anyone on the way to read.
    let reason = if super::inject::carries_a_credential(&head.headers) {
        crate::sandbox::control::CREDENTIAL_IN_CLEAR
    } else {
        "allowed"
    };
    let allow_seq = ctx.outcome_l7(
        crate::sandbox::control::Proto::Http,
        crate::sandbox::control::HttpVer::H1,
        // Cleartext is always HTTP/1.1; a gRPC/Connect-streaming content-type still tags (rare over
        // cleartext, but honest if it occurs).
        crate::sandbox::control::RpcKind::from_content_type(
            head.header("content-type").unwrap_or_default(),
        ),
        &host,
        port,
        Some(method),
        Some(&path),
        StatKind::Allow,
        reason,
    );

    // Register the open cleartext tunnel for `sbx net live` until this function returns (the tunnel
    // closes). This is inspected cleartext, so the byte counters reflect application data.
    let flow = ctx.register_flow(&host, port, crate::sandbox::control::Proto::Http);

    // Open the traffic capture, recording the client's own head. No credential is ever injected on
    // a cleartext request, so no injected names accompany it. What is forwarded is not this byte for
    // byte: `reserialize_request` writes out what sbx parsed, which drops the hop-by-hop headers
    // (`Connection`, `Proxy-Connection`, `Proxy-Authorization`, `Expect`) and states its own
    // `Connection: close`. What the capture answers is what the client sent.
    let capture = ctx.begin_capture(allow_seq, &host);
    if let Some(c) = &capture {
        c.set_request(head_bytes, &[]);
    }

    // 8. Forward the request in **origin-form** (`GET /path HTTP/1.1`) with the client's `Host` — an
    //    origin server, unlike a proxy, expects the path, not the absolute-form URL. No credential is
    //    injected (a header secret never rides a cleartext request). `Connection: close` is forced so
    //    the upstream closes after the one response (the reserializer strips hop-by-hop headers).
    // On SP, as an origin server reads it: `split_whitespace` also ends a token at a Unicode
    // space, so a target carrying one yields a version read out of the target itself.
    let version = wire::request_line_version(&head.request_line).unwrap_or("HTTP/1.1");
    let origin = Head {
        request_line: format!("{method} {path} {version}"),
        headers: head.headers.clone(),
    };
    // Never reused: reuse exists to amortize a TLS handshake, and a cleartext leg has none to save.
    // When the response will be scanned for a reflected credential, `identity` is forced so the scan
    // reads the bytes the cage would receive rather than a compressed body the mask cannot see into;
    // otherwise the client's own `Accept-Encoding` is forwarded as it was written.
    let reserialized = reserialize_request(&origin, &[], None, false, masks_reflection);
    if upstream.write_all(&reserialized).is_err() {
        return NoFinalHead::UpstreamClosed.refuse(
            &mut client,
            ctx,
            crate::sandbox::control::Proto::Http,
            &host,
            port,
            method,
            &path,
        );
    }
    flow.up
        .fetch_add(reserialized.len() as u64, Ordering::Relaxed);
    if body_len > 0 && head_expects_continue(head) {
        let _ = client.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
        let _ = client.flush();
    }
    // Teed as it is relayed — a pass-through, so the forwarded stream is unchanged. A failure here
    // may be either side's, a client that stopped sending or an upstream that stopped taking, so it
    // stays the dropped connection rather than a refusal blaming the upstream.
    copy_exact(
        &mut tee_request_body(&mut client, capture.as_ref()),
        &mut upstream,
        body_len,
    )?;
    flow.up.fetch_add(body_len, Ordering::Relaxed);
    if upstream.flush().is_err() {
        return NoFinalHead::UpstreamClosed.refuse(
            &mut client,
            ctx,
            crate::sandbox::control::Proto::Http,
            &host,
            port,
            method,
            &path,
        );
    }

    // The request is permitted and fully forwarded; the response may now idle between bursts, so
    // lift the upstream read timeout for the relay below (same rationale as the tunneled path).
    begin_response_stream(&upstream);

    // 9. Relay the response head, then stream its framed body to the client and close. Inbound
    //    masking is scoped to the responses of an injection-target host, by the *same* question the
    //    other inspected planes ask and decided above, because it covers the head as much as the
    //    body. What that leaves open is narrow and deliberate: a value observed at step 6b can name a
    //    host no injection targets, so that host reflecting it back is not masked. Masking every
    //    host's response instead would scan every body of every allowed request, which is the cost
    //    the scoping decision exists to avoid.
    let head_masking: &[SecretNeedle] = if masks_reflection {
        &creds.needles
    } else {
        &[]
    };
    let mut up_br = BufReader::new(upstream);
    let RelayedHead {
        head: resp_head,
        framing,
        no_final,
        ..
    } = relay_response_head(
        &mut up_br,
        &mut client,
        &flow.down,
        capture.as_ref(),
        head_masking,
        method,
        // One request per connection on this plane, so the client is told `close` in sbx's own
        // words rather than in whatever the upstream chose to answer.
        &ClientLeg::Close,
    )?;
    // An upstream that produced no final head is answered rather than fallen through, and on this
    // plane that is load-bearing rather than symmetry with the other two. With no final head the
    // framing is "read to the close", so the body relay below would hand whatever the upstream is
    // still sending to the client as a body: an upstream cut off for flooding interim heads would
    // have its flood carried anyway, past the ceiling that stopped the head relay, on a leg whose
    // read bound `begin_response_stream` has already lifted.
    if let Some(why) = no_final {
        return why.refuse(
            &mut client,
            ctx,
            crate::sandbox::control::Proto::Http,
            &host,
            port,
            method,
            &path,
        );
    }
    if let Some(code) = parse_status_code(&resp_head)
        && code >= 200
    {
        // Through the shared route the other planes take, with an empty injected list because a
        // cleartext request never carries a credential — stated here as the argument rather than
        // held as a reason to reach past it. The two spellings did the same thing only as long as
        // that stayed true, and an invariant kept in one file about another is the shape the proxy
        // has already drifted along once.
        note_final_status(ctx, allow_seq, &creds, &[], code);
    }
    // Count upstream→client (`down`) through the body; the head was counted as it was relayed.
    // Teed ahead of the reflection masking — the capture masks its own buffers at filing time. The
    // relay's keep-alive answer has nothing to feed here: this plane serves one request per
    // connection and both legs close after it.
    relay_response_body(
        &mut up_br,
        &mut client,
        &framing,
        &flow.down,
        capture.as_ref(),
        masks_reflection,
        &creds.needles,
    )?;
    Ok(())
}
