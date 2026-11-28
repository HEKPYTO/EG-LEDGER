# Frame — newline-delimited bytes

`FrameReader` reads one `\n`-terminated frame at a time. Payload bytes are
returned verbatim: no escaping, trimming, decoding, or normalization. Partial
reads are assembled across calls, and bytes already buffered stay available for
the next frame.

`write_frame` appends one `\n` to the payload and flushes the writer.

## Cap

The default cap is 16 MiB. `with_cap` overrides it. A frame whose payload is
exactly `cap` bytes is accepted; `cap + 1` bytes are rejected with
`FrameError::TooLarge`. Data ending without a final `\n` yields
`FrameError::Unterminated`. I/O failures yield `FrameError::Io`.

The proxy treats any frame error as a protocol failure and exits 2.
