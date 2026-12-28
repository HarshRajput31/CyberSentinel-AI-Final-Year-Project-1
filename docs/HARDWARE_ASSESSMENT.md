# HARDWARE_ASSESSMENT.md

**Phase:** 00 · **Date:** 2026-12-23 · **Method:** read-only inspection of the live
workstation (no changes made, no packages installed).

## 1. Host summary

| Attribute | Value |
|-----------|-------|
| OS | Ubuntu 24.04.5 LTS (Noble), kernel 7.0.0-56-generic |
| Hostname | harsh.rajput |
| CPU | Intel Core i5-4570 @ 3.20 GHz |
| Cores / threads | 4 physical cores / 4 threads (no Hyper-Threading) |
| Virtualization | VT-x present and enabled (`vmx` in `/proc/cpuinfo`); `/dev/kvm` present |
| RAM | 15 GiB total (~10 GiB available at assessment) |
| Swap | 14 GiB |
| Disk | 110 GB root (`/dev/sda2`), **65 GB free** (38% used) |
| GPU | NVIDIA GK208B **GeForce GT 710** (rev a1) |
| GPU driver | **Not installed** (`nvidia-smi` absent) |

## 2. Installed toolchain

| Tool | Version | Tool | Status |
|------|---------|------|--------|
| Python | 3.12.3 (+venv, pip 24.0) | docker-compose (standalone) | not installed |
| Node.js | 24.24.0 | podman | not installed |
| npm | 11.21.3 | libvirt / virsh | **not installed** |
| Docker Engine | 29.1.3 | qemu-system-x86_64 | **not installed** |
| Docker Compose plugin | 2.40.3 (`docker compose`) | go / rust / java | not installed |
| gcc | 13.3.0 | psql / mysql / redis-cli / mongod | not installed |
| make | 4.3 | terraform / kubectl / helm / ansible | not installed |
| jq / curl / wget | present | docker buildx | not installed |

- User `harsh-rajput` is in the **`docker`** group (daemon usable without sudo).
- Docker storage driver: `overlayfs`; daemon reports 4 CPUs, 15.56 GiB.
- User is **not** in a `kvm` group; `/dev/kvm` has an ACL (`+`) — access to be
  confirmed in Phase 01 before relying on KVM.

## 3. Resource verdict (drives the whole architecture)

| Finding | Consequence for design |
|---------|------------------------|
| **No usable GPU** (GT 710, 2 GB, no driver, Kepler/deprecated) | ❌ No local LLM, no GPU ML. **LLM = Anthropic Claude API. ML = CPU-only** (scikit-learn, small models). |
| **15 GiB RAM, 4 cores** | Single-node everything. No Kubernetes. Run heavy services sparingly; **≤1 Windows/analysis VM at a time** in L5. |
| VT-x + /dev/kvm present, but **no qemu/libvirt** | KVM is *possible* but needs install in Phase 01. MVP malware lab leans on containerized/static analysis first; full-VM detonation is P2. |
| 65 GB free disk | Adequate for images, synthetic datasets, indexes. VM disk images and pcaps stay out of git and are pruned. |
| Docker + Compose present | ✅ Container-first orchestration is the default isolation mechanism. |

## 4. Indicative memory budget (steady-state MVP target ≤ ~12 GiB)

| Component | Approx RAM | Notes |
|-----------|-----------:|-------|
| OS + desktop baseline | ~2.0 GiB | measured ~5.5 GiB used incl. apps; headroom via closing apps |
| PostgreSQL | ~0.5 GiB | tuned small |
| Redis + workers | ~0.5 GiB | |
| FastAPI backend | ~0.5 GiB | |
| SIEM store (OpenSearch single-node) | ~2–4 GiB | **budget risk**; see ADR-0007 for lightweight fallback |
| Frontend dev server (build time only) | ~0.5 GiB | served static in prod |
| Digital twin + generators | ~0.5 GiB | |
| Agent runtime (CPU ML + API calls) | ~1.0 GiB | models memory-mapped |
| **L5 analysis VM (when active)** | up to 4 GiB | **mutually exclusive with heavy SIEM load** |

**Conclusion:** the full platform fits only if heavy consumers (OpenSearch and an L5
VM) are **not run simultaneously**. This is a formal operating constraint, captured in
`docs/SYSTEM_ARCHITECTURE.md` and `docs/KNOWN_ISSUES.md` (KI-001).

## 5. Gaps to close in Phase 01 (install phase, on approval)

- Decide SIEM store: OpenSearch single-node **vs** lightweight log store (ADR-0007).
- Install (if KVM path approved): `qemu-kvm`, `libvirt-daemon-system`, add user to
  `kvm`/`libvirt` groups. Otherwise container-only L5 for MVP.
- Python venv + backend deps; Node deps for frontend; DB client tooling.
- Confirm `/dev/kvm` usability for the owner's account.
