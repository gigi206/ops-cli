//! `sbx secret check`: resolving the credentials a launch resolves, without a launch.
//!
//! No source is read in this module. The walk is the one a launch reads a chain by
//! ([`egress::answering_source`]), and a resolver plugin granted a broker is given the one a launch
//! stands up ([`broker_plugins`]), so the answer cannot differ from the launch's. What is the
//! verb's own is that this preparation is made for a plugin only: a variable, a file and a sops
//! document are read by sbx itself, on a host that cannot sandbox as on any other.

use super::build::{BrokerHost, BrokersUp, broker_plugins};
use super::{egress, unresolved_engine};
use crate::config::SecretSource;
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Whether the resolver of a credential may reach the brokers of the launch it is resolved for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Brokered {
    /// It may: a wire credential, an operation's.
    Yes,
    /// It may not: a broker's own credential and the image registry's, which a launch resolves
    /// before any broker stands.
    No,
}

/// What resolving credentials takes: the directory a relative path is read from, and, when a plugin
/// is asked for one of them, the engine it runs under and the brokers it was granted.
pub(crate) struct CredentialProbe {
    project_root: PathBuf,
    /// The sandbox engine. Empty when no plugin is asked, and then read by nothing: it is the
    /// plugin's source alone that runs under it.
    bwrap: PathBuf,
    /// The standing brokers, torn down with the probe. `None` when no plugin that is asked was
    /// granted one, or when they did not come up.
    brokers: Option<BrokersUp>,
}

/// Why a launch of `cfg` for the project at `project_root` does not read the `secret` of a broker,
/// by the broker's name. The error is one a launch stops on too, already printed.
///
/// Such a launch goes on, without the broker or with one that places no credential, so the source
/// is not read to answer for it: it may unlock a vault for a value nothing would take.
pub(crate) fn unread_broker_secrets(
    cfg: &crate::config::Resolved,
    project_root: &Path,
) -> Result<BTreeMap<String, String>, ExitCode> {
    if cfg.brokers.iter().all(|broker| broker.secret.is_empty()) {
        return Ok(BTreeMap::new());
    }
    let layout = crate::layout_or_fail()?;
    Ok(super::build::unread_broker_secrets(
        &layout,
        cfg,
        project_root,
    ))
}

impl CredentialProbe {
    /// Prepare to resolve `chains`, the credentials `cfg` declares for the project at
    /// `project_root`. The error is one a launch stops on too, already printed: the data directory
    /// or the sandbox engine a plugin needs is not usable.
    ///
    /// Brokers that do not come up are not an error here. The reason was printed, and the resolver
    /// that was granted one runs without it and answers for its own credential, where stopping would
    /// leave the others unanswered. What `told` says of one is not printed.
    pub(crate) fn new<'a>(
        cfg: &crate::config::Resolved,
        project_root: &Path,
        told: &BTreeMap<String, String>,
        chains: impl IntoIterator<Item = (&'a [SecretSource], Brokered)>,
    ) -> Result<Self, ExitCode> {
        let mut probe = Self {
            project_root: project_root.to_path_buf(),
            bwrap: PathBuf::new(),
            brokers: None,
        };
        let (mut plugin_asked, mut broker_granted) = (false, false);
        for (sources, brokered) in chains {
            for source in sources {
                if let SecretSource::Plugin { plugin, .. } = source {
                    plugin_asked = true;
                    broker_granted |=
                        brokered == Brokered::Yes && !plugin.sandbox.brokers.is_empty();
                }
            }
        }
        if !plugin_asked {
            return Ok(probe);
        }
        let layout = crate::layout_or_fail()?;
        // A plugin is run because it sits in a tree a project cannot write, which rests on the data
        // directory being owner-only: established before the first one runs, as a launch does.
        if let Err(e) = crate::store::ensure(&layout) {
            crate::diag::error(&format!("sbx: cannot prepare the data directory: {e}"));
            return Err(ExitCode::FAILURE);
        }
        probe.bwrap = crate::store::try_resolve_bwrap(Some(&layout))
            .map_err(|miss| unresolved_engine("bubblewrap (the sandbox engine)", &miss))?
            .path;
        if broker_granted && !cfg.brokers.is_empty() {
            let host = BrokerHost {
                layout: &layout,
                cfg,
                cwd: project_root,
                bwrap: &probe.bwrap,
                quiet: true,
                needles: None,
                told: Some(told),
            };
            probe.brokers = broker_plugins(&host, None).ok();
        }
        Ok(probe)
    }

    /// Which of `sources` answers for the credential `label` names, by its place in the chain, or
    /// why none does, in the words a launch says it with. The value is not returned.
    pub(crate) fn answering(
        &self,
        sources: &[SecretSource],
        label: &str,
        brokered: Brokered,
    ) -> io::Result<usize> {
        let brokers = match (&self.brokers, brokered) {
            (Some(up), Brokered::Yes) => up.reachable.as_slice(),
            _ => &[],
        };
        egress::answering_source(sources, label, &self.project_root, &self.bwrap, brokers)
    }
}
