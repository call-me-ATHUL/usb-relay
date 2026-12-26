# usb-relay

Low-level USB capture + protocol decode for a MediaTek/Motorola phone that only
enumerates as preloader (`0e8d:2000`) and resets mid-handshake.

Two halves:

- `capture-usb.bt` — eBPF (bpftrace) kprobe on `usb_submit_urb`. Filters to
  MediaTek (`0x0e8d`), Motorola (`0x22b8`) and Google/fastboot (`0x18d1`)
  devices, then prints one line per URB: timestamp, devnum, endpoint,
  direction, length and the first 8 payload bytes as integers (line-safe, so
  the MTK handshake's `0x0a` byte cannot break parsing).
- `relay/` — Rust decoder. Reads those lines and classifies each URB as
  fastboot command/response, MTK preloader handshake, or MTK BROM, printing a
  human line or JSONL.

## Build

```sh
cd relay
cargo build --release
cargo test
```

`target/release/relay` is the binary.

## Run

Needs root for the kprobe. `relay` itself is unprivileged.

```sh
sudo bpftrace capture-usb.bt | ./relay/target/release/relay
```

Save and decode later:

```sh
sudo bpftrace capture-usb.bt > usb.raw      # capture
./relay/target/release/relay usb.raw --summary   # decode a file
./relay/target/release/relay usb.raw --jsonl -o usb.jsonl
```

Check the script parses without attaching:

```sh
bpftrace --dry-run capture-usb.bt   # expects "Missing CAP_DAC_READ_SEARCH", i.e. parsing passed
```

## Record format

```
USB <ts_ns> dev=<n> ep=<n> <in|out> len=<n> b0 b1 b2 b3 b4 b5 b6 b7
```

Decoded classes: `FB-CMD`, `FB-RESP`, `MTK-HANDSHAKE` (`0a 50 05 00`),
`MTK-BROM` (`5f 4c d5 5f`), `EMPTY`, `UNKNOWN`.

## Known limits

- Only the first 8 payload bytes are captured; enough to identify a frame, not
  to reconstruct a transfer.
- `usb_submit_urb` sees the URB before the host controller runs it, so a URB
  printed here was submitted, not necessarily completed. Pair with
  `usb_hcd_giveback_urb` if completion matters.
- The struct offsets (`urb->dev`, `->pipe`, `->transfer_buffer`,
  `->transfer_buffer_length`, `dev->devnum`, `dev->descriptor`) are resolved
  from kernel BTF at bpftrace load time; a kernel without BTF will not work.
