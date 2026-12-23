use crate::protocol::PluginMessage;
use crate::socket::socket_path;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;

/// Longest accepted protocol line. A peer that never sends a newline must not be
/// able to grow our buffer without bound.
pub const MAX_LINE_BYTES: u64 = 1024 * 1024;

/// Read one `\n`-terminated line of at most [`MAX_LINE_BYTES`]. `Ok(0)` is EOF;
/// an over-long line is an `InvalidData` error (the stream is then unusable).
pub fn read_line_bounded<R: BufRead>(reader: &mut R, line: &mut String) -> std::io::Result<usize> {
    read_line_capped(reader, line, MAX_LINE_BYTES)
}

fn read_line_capped<R: BufRead>(
    reader: &mut R,
    line: &mut String,
    max: u64,
) -> std::io::Result<usize> {
    let n = reader.by_ref().take(max).read_line(line)?;
    if n as u64 >= max && !line.ends_with('\n') {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "protocol line too long",
        ));
    }
    Ok(n)
}

/// Drive a plugin socket reader line-by-line until EOF, error or an over-long line.
/// Calls `on_line` for each non-empty line; clears buffer between calls.
pub fn drain_lines<R: Read>(reader: R, on_line: impl FnMut(&str)) {
    drain_buffered(BufReader::new(reader), on_line);
}

/// As [`drain_lines`], continuing an existing buffered reader — bytes it already
/// consumed (a message that arrived in the same write as the previous one) are
/// not lost.
pub fn drain_buffered<R: BufRead>(mut reader: R, mut on_line: impl FnMut(&str)) {
    let mut line = String::new();
    while read_line_bounded(&mut reader, &mut line).is_ok() && !line.is_empty() {
        on_line(&line);
        line.clear();
    }
}

/// Connects to the mgd core daemon and sends the Identify message.
pub fn connect_and_identify(name: &str, version: &str, capabilities: Vec<&str>) -> UnixStream {
    let path = socket_path();
    let mut retries = 0;
    let mut stream = loop {
        match UnixStream::connect(&path) {
            Ok(s) => break s,
            Err(e) => {
                retries += 1;
                if retries >= 20 {
                    eprintln!("Failed to connect to mgd after 20 attempts: {e}");
                    std::process::exit(1);
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        }
    };

    let identify = PluginMessage::Identify {
        name: name.to_string(),
        version: version.to_string(),
        capabilities: capabilities.into_iter().map(|s| s.to_string()).collect(),
    };
    let _ = writeln!(stream, "{}", serde_json::to_string(&identify).unwrap());
    stream
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// G2: every buffered line is delivered, none lost to an earlier reader.
    #[test]
    fn buffered_reader_keeps_following_messages() {
        let mut r = BufReader::new(Cursor::new(b"first\nsecond\nthird\n".to_vec()));
        let mut line = String::new();
        read_line_bounded(&mut r, &mut line).unwrap();
        assert_eq!(line, "first\n");
        let mut rest = Vec::new();
        drain_buffered(r, |l| rest.push(l.to_owned()));
        assert_eq!(rest, vec!["second\n", "third\n"]);
    }

    /// G5: a line with no terminator within the cap is refused.
    #[test]
    fn overlong_line_is_rejected() {
        let mut r = BufReader::new(Cursor::new(vec![b'x'; 100]));
        let mut line = String::new();
        let e = read_line_capped(&mut r, &mut line, 32).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidData);
        let mut ok = BufReader::new(Cursor::new(b"short\n".to_vec()));
        let mut l2 = String::new();
        assert_eq!(read_line_capped(&mut ok, &mut l2, 32).unwrap(), 6);
    }
}
