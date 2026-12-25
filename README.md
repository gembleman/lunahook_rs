# lunahook_rs

A Rust port of the text-hook core of [LunaHook](https://github.com/HIllya51/LunaTranslator). A DLL injected into a visual novel finds the game engine, hooks its text functions and sends the text to a host process over named pipes. It can also write a translation back into the game.

Windows only, x86 and x64.

## What it contains

- Engine adapters: 267 for 32-bit games and 24 for 64-bit games.
- Script runtimes: Lua 5.1, Python 2 and 3 (Ren'Py), Mono, IL2CPP and V8.
- Hook backends: inline (`JMP`) detours and INT3 breakpoints through a vectored exception handler.
- Hook codes: parser and generator for the H, X, HX and R forms.
- `lunactl`: a command-line host that injects the DLL and prints the text.

## Build

A game needs the DLL of its own architecture, so build both:

```powershell
rustup target add i686-pc-windows-msvc x86_64-pc-windows-msvc
cargo build --release --target i686-pc-windows-msvc
cargo build --release --target x86_64-pc-windows-msvc
```

Each build writes `lunahook_rs.dll` and `lunactl.exe` to `target/<target>/release`.

## Use `lunactl`

```powershell
lunactl --pid 1234 --dll lunahook_rs.dll --out text.txt
```

| Option | Effect |
| --- | --- |
| `--out <file>` | Save only the cleaned text |
| `--log <file>`, `--no-log` | Set the full log file (default `lunactl.log`) or turn it off |
| `--stream-secs <n>` | Set how long to receive text |
| `--add-hook <code>` | Add a hook, for example `"HQ4@1234:game.exe"` |
| `--remove-hook <code>` | Remove a hook |
| `--restore-hooks` | Install removed hooks again |
| `--search`, `--force-search` | Search for hooks when no engine adapter gives text. This can crash the game |
| `--probe-hook <code>` | Print the stack and registers at an address |

## Use the library

```rust
use lunahook_rs::{BytePattern, scan};

let signature = BytePattern::parse("48 8b ?? 90")?;
let offsets = scan(&[0x48, 0x8b, 0x11, 0x90], &signature);
```

```rust
use lunahook_rs::hookcode::{generate, parse};

let parsed = parse("/HQ4N-4@12345:game.exe")?;
let code = generate(&parsed.param, parsed.address)?;
```

## License

GPL-3.0, the license of LunaTranslator, from which this code and its font and character tables are derived. See [LICENSE](LICENSE).
