This is a Rust library for the `adb` protocol. I create this project to learn Rust and how to make the connection with `adbd` without `adb server`.

Usage:
```shell
adb-client <host>:<port> <command>
```

Build:
```shell
cargo zigbuild --release --target x86_64-unknown-linux-musl
```
