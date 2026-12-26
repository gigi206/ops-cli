//! `sbx web`: start the web console.

use std::ffi::OsString;
use std::process::ExitCode;

use crate::cli::option_value;
use crate::diag;

/// The ports no browser opens a page at, which the Fetch standard names its bad ports: each is one
/// of another service, which a page could otherwise have the browser speak to.
const REFUSED_BY_BROWSERS: &[u16] = &[
    1, 7, 9, 11, 13, 15, 17, 19, 20, 21, 22, 23, 25, 37, 42, 43, 53, 69, 77, 79, 87, 95, 101, 102,
    103, 104, 109, 110, 111, 113, 115, 117, 119, 123, 135, 137, 139, 143, 161, 179, 389, 427, 465,
    512, 513, 514, 515, 526, 530, 531, 532, 540, 548, 554, 556, 563, 587, 601, 636, 989, 990, 993,
    995, 1719, 1720, 1723, 2049, 3659, 4045, 4190, 5060, 5061, 6000, 6566, 6665, 6666, 6667, 6668,
    6669, 6679, 6697, 10080,
];

/// `sbx web [--port <n>] [--no-open]`.
pub(super) fn web_cmd(args: &[OsString]) -> ExitCode {
    let (port, open) = match parse(args) {
        Ok(parsed) => parsed,
        Err(why) => {
            diag::error(&why);
            return ExitCode::from(2);
        }
    };
    let project = match crate::config_cwd() {
        Ok(cwd) => cwd,
        Err(code) => return code,
    };
    if project.to_str().is_none() {
        diag::error(&format!(
            "sbx: web: the path of this folder is not text, so the page could not name it: {}",
            diag::visible_path(&project)
        ));
        return ExitCode::FAILURE;
    }
    crate::web::serve(port, open, project)
}

/// The port to listen on, `0` for a free one, and whether to open a browser.
fn parse(args: &[OsString]) -> Result<(u16, bool), String> {
    let (mut port, mut open) = (0, true);
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--no-open") => open = false,
            Some("--port") => {
                let given = option_value(args.next(), "web", "--port", "a port")?;
                port = given
                    .parse()
                    .ok()
                    .filter(|port| *port != 0)
                    .ok_or_else(|| {
                        format!(
                            "sbx: web: `{}` is not a port: a number from 1 to 65535",
                            diag::visible(given)
                        )
                    })?;
                if REFUSED_BY_BROWSERS.contains(&port) {
                    return Err(format!(
                        "sbx: web: no browser opens a page at port {port}, which is another \
                         service's: give another, or none for one that is free"
                    ));
                }
            }
            _ => {
                return Err(format!(
                    "sbx: web: {}",
                    crate::cli::unexpected_argument(arg, &["web"])
                ));
            }
        }
    }
    Ok((port, open))
}

#[cfg(test)]
mod tests {
    use super::parse;
    use std::ffi::OsString;

    fn parsed(line: &str) -> Result<(u16, bool), String> {
        let args: Vec<OsString> = line.split_whitespace().map(OsString::from).collect();
        parse(&args)
    }

    #[test]
    fn the_line_names_a_port_and_whether_a_browser_opens() {
        assert_eq!(parsed(""), Ok((0, true)));
        assert_eq!(parsed("--no-open"), Ok((0, false)));
        assert_eq!(parsed("--port 8443 --no-open"), Ok((8443, false)));
    }

    #[test]
    fn a_line_that_names_no_port_is_refused() {
        for line in [
            "--port",
            "--port 0",
            "--port 65536",
            "--port x",
            "8080",
            "-p 1",
        ] {
            assert!(parsed(line).is_err(), "{line}");
        }
    }

    /// The console would print a link that opens nowhere.
    #[test]
    fn a_port_no_browser_opens_is_refused() {
        for port in [22, 6000, 6667, 10080] {
            let why = parsed(&format!("--port {port}")).unwrap_err();
            assert!(why.contains(&format!("port {port}")), "{why}");
        }
        for port in [80, 6001, 6670, 8080, 65535] {
            assert_eq!(parsed(&format!("--port {port}")), Ok((port, true)));
        }
    }
}
