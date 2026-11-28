use std::error::Error;
use std::fmt;
use std::io::{Read, Write};

pub const DEFAULT_FRAME_CAP: usize = 16 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    TooLarge,
    Unterminated,
    Io,
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::TooLarge => "frame exceeds cap",
            Self::Unterminated => "unterminated frame",
            Self::Io => "frame I/O failed",
        };
        f.write_str(message)
    }
}

impl Error for FrameError {}

pub struct FrameReader<R: Read> {
    reader: R,
    cap: usize,
    buffered: Vec<u8>,
}

impl<R: Read> FrameReader<R> {
    pub fn new(reader: R) -> Self {
        Self::with_cap(reader, DEFAULT_FRAME_CAP)
    }

    pub fn with_cap(reader: R, cap: usize) -> Self {
        Self {
            reader,
            cap,
            buffered: Vec::new(),
        }
    }

    pub fn read_frame(&mut self) -> Result<Option<Vec<u8>>, FrameError> {
        let mut chunk = [0u8; 8192];
        loop {
            if let Some(end) = self.buffered.iter().position(|byte| *byte == b'\n') {
                if end > self.cap {
                    return Err(FrameError::TooLarge);
                }
                let frame = self.buffered[..end].to_vec();
                self.buffered.drain(..end + 1);
                return Ok(Some(frame));
            }
            if self.buffered.len() > self.cap {
                return Err(FrameError::TooLarge);
            }
            let count = self.reader.read(&mut chunk).map_err(|_| FrameError::Io)?;
            if count == 0 {
                return if self.buffered.is_empty() {
                    Ok(None)
                } else {
                    Err(FrameError::Unterminated)
                };
            }
            self.buffered.extend_from_slice(&chunk[..count]);
        }
    }
}

pub fn write_frame<W: Write>(writer: &mut W, frame: &[u8]) -> Result<(), FrameError> {
    writer
        .write_all(frame)
        .and_then(|()| writer.write_all(b"\n"))
        .and_then(|()| writer.flush())
        .map_err(|_| FrameError::Io)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{self, Read};

    struct Chunked {
        bytes: Vec<u8>,
        offset: usize,
        chunk: usize,
    }

    impl Chunked {
        fn new(bytes: Vec<u8>, chunk: usize) -> Self {
            Self {
                bytes,
                offset: 0,
                chunk,
            }
        }
    }

    impl Read for Chunked {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if self.offset >= self.bytes.len() {
                return Ok(0);
            }
            let count = out
                .len()
                .min(self.chunk)
                .min(self.bytes.len() - self.offset);
            out[..count].copy_from_slice(&self.bytes[self.offset..self.offset + count]);
            self.offset += count;
            Ok(count)
        }
    }

    #[test]
    fn reads_frame_across_partial_reads() {
        let payload = b"{\"method\":\"tools/list\",\"params\":{}}";
        let mut bytes = payload.to_vec();
        bytes.push(b'\n');
        bytes.extend_from_slice(b"second\n");
        let mut reader = FrameReader::with_cap(Chunked::new(bytes, 1), 1024);
        assert_eq!(reader.read_frame().unwrap().unwrap(), payload);
        assert_eq!(reader.read_frame().unwrap().unwrap(), b"second");
        assert!(reader.read_frame().unwrap().is_none());
    }

    #[test]
    fn accepts_frame_at_exact_cap() {
        let payload = vec![b'x'; 32];
        let mut bytes = payload.clone();
        bytes.push(b'\n');
        let mut reader = FrameReader::with_cap(Chunked::new(bytes, 7), 32);
        assert_eq!(reader.read_frame().unwrap().unwrap(), payload);
    }

    #[test]
    fn rejects_frame_over_cap() {
        let mut bytes = vec![b'x'; 33];
        bytes.push(b'\n');
        let mut reader = FrameReader::with_cap(Chunked::new(bytes, 8), 32);
        assert_eq!(reader.read_frame(), Err(FrameError::TooLarge));
    }

    #[test]
    fn rejects_unterminated_frame() {
        let mut reader = FrameReader::with_cap(Chunked::new(b"partial".to_vec(), 2), 32);
        assert_eq!(reader.read_frame(), Err(FrameError::Unterminated));
    }

    #[test]
    fn writer_preserves_payload_bytes() {
        let mut out = Vec::new();
        write_frame(&mut out, b" {\"a\":1}\r ").unwrap();
        assert_eq!(out, b" {\"a\":1}\r \n");
    }
}
