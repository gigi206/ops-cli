//! `sbx web`: start the web console.

use std::ffi::OsString;
use std::process::ExitCode;

use crate::cli::option_value;
use crate::diag;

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
}
