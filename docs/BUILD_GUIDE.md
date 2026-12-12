# de-voidlink Build & Setup Guide

## Prerequisites

### Required Tools

| Tool | Minimum Version | Purpose | Installation |
|------|----------------|---------|--------------|
| Zig | 0.13.0 | Beacon (implant simulator) | See below |
| Go | 1.18 | C2 server | See below |
| GCC | 11 | Arsenal plugins | System package manager |

### Installing Zig

**Option 1: Download from official site**
```bash
# Download (replace with latest version)
wget https://ziglang.org/download/0.13.0/zig-linux-x86_64-0.13.0.tar.xz
tar -xf zig-linux-x86_64-0.13.0.tar.xz
sudo mv zig-linux-x86_64-0.13.0 /opt/zig
sudo ln -sf /opt/zig/zig /usr/local/bin/zig

# Verify
zig version
```

**Option 2: Using snap (Ubuntu/Debian)**
```bash
sudo snap install zig --classic --edge
zig version
```

**Option 3: Using package manager (if available)**
```bash
# Arch Linux
sudo pacman -S zig

# FreeBSD
sudo pkg install zig
```

### Installing Go

**Option 1: Download from official site**
```bash
# Download (replace with latest version)
wget https://go.dev/dl/go1.21.0.linux-amd64.tar.gz
sudo tar -C /usr/local -xzf go1.21.0.linux-amd64.tar.gz
export PATH=$PATH:/usr/local/go/bin

# Add to your shell profile
echo 'export PATH=$PATH:/usr/local/go/bin' >> ~/.bashrc

# Verify
go version
```

**Option 2: Using package manager**
```bash
# Ubuntu/Debian
sudo apt update
sudo apt install golang-go

# RHEL/CentOS/Fedora
sudo yum install golang
# or
sudo dnf install golang

# Arch Linux
sudo pacman -S go
```

### Installing GCC

**Ubuntu/Debian:**
```bash
sudo apt update
sudo apt install build-essential
gcc --version
```

**RHEL/CentOS/Fedora:**
```bash
sudo yum groupinstall "Development Tools"
# or
sudo dnf groupinstall "Development Tools"
gcc --version
```

**Arch Linux:**
```bash
sudo pacman -S base-devel
gcc --version
```

## Building

### Quick Build

```bash
# Build all components (benign mode)
make

# Build with operational mode (real payloads)
make OPERATIONAL=1
```

### Component-Specific Builds

```bash
# Build only the Zig beacon
make core

# Build only the Go C2 server
make c2

# Build only the C arsenal plugins
make arsenal

# Build with debug symbols
make core-debug
```

### Verification

After building, verify all components:

```bash
# Check binaries exist
ls -lh build/phantom-beacon
ls -lh build/c2server
ls -lh build/arsenal/*.o

# Test C2 server starts
./build/c2server --bind 127.0.0.1:8080 --mode voidlink --max-runtime 5

# Test beacon in dry-run mode
./build/phantom-beacon --dry-run --c2-addr 127.0.0.1 --c2-port 8080
```

## Running

### Start C2 Server

```bash
# Basic (localhost only, auto-kills after 300s)
./build/c2server --bind 127.0.0.1:8080 --mode voidlink --verbose

# With TLS (not yet implemented)
./build/c2server --bind 127.0.0.1:8443 --tls

# AI cadence mode
./build/c2server --bind 127.0.0.1:8080 --mode ai-cadence
```

### Run Beacon

**Dry-run mode (safe, no syscalls):**
```bash
./build/phantom-beacon --dry-run --c2-addr 127.0.0.1 --c2-port 8080
```

**Live mode (requires safety env var):**
```bash
PHANTOM_LINK_SAFETY=1 ./build/phantom-beacon \
  --live \
  --c2-addr 127.0.0.1 \
  --c2-port 8080 \
  --max-runtime 30 \
  --max-iterations 5
```

### Run Integration Tests

```bash
make test
```

## Troubleshooting

### Build Errors

**"zig not found"**
- Install Zig 0.13.0 or later
- Ensure `zig` is in your PATH
- Verify with `zig version`

**"go not found"**
- Install Go 1.18 or later
- Ensure `go` is in your PATH
- Verify with `go version`

**"gcc not found"**
- Install build-essential (Ubuntu/Debian) or Development Tools (RHEL/CentOS)
- Verify with `gcc --version`

### Runtime Errors

**"PHANTOM_LINK_SAFETY!=1, forcing dry-run"**
- This is expected behavior for safety
- Set `PHANTOM_LINK_SAFETY=1` to enable live mode
- Only use in controlled lab environments

**"connection refused" when beacon contacts C2**
- Ensure C2 server is running
- Check firewall rules
- Verify C2 address and port match

**"encryption error" or decryption failures**
- Ensure both beacon and C2 are built in same mode (benign or operational)
- Check that `VOIDLINK_SECRET` environment variable matches (operational mode)

### Detection Rule Validation

**Install YARA for rule validation:**
```bash
# Ubuntu/Debian
sudo apt install yara

# RHEL/CentOS
sudo yum install yara

# Or build from source
wget https://github.com/VirusTotal/yara/archive/v4.5.0.tar.gz
tar -xzf v4.5.0.tar.gz
cd yara-4.5.0
./bootstrap.sh
./configure
make
sudo make install
```

**Validate rules:**
```bash
make detection-yara
```

## Security Notes

### Safety Controls

1. **PHANTOM_LINK_SAFETY=1** — Required for live mode
2. **--dry-run** — Default mode, logs syscalls without executing
3. **--max-runtime N** — Auto-terminates after N seconds
4. **Localhost binding** — C2 defaults to 127.0.0.1:8080
5. **Benign payloads** — Stage downloads return placeholders, not real malware

### Operational Mode

**WARNING:** Operational mode (`make OPERATIONAL=1`) enables real payload execution. Only use in:
- Isolated lab environments
- Controlled red team exercises
- Authorized security research

**Never use operational mode on:**
- Production systems
- Networks you don't own
- Systems without explicit authorization

## Getting Help

- Check `docs/INTERNAL.md` for architecture details
- Check `docs/OPERATOR_GUIDE.md` for usage examples
- Review `SAFETY.md` for responsible use policy
- Open an issue on GitHub for bugs or questions

## License

MIT — see LICENSE file