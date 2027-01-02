# BORE, USB Arsenal and NoMount source integration

Target: `kernel_platform/common`, Android 16 / Linux 6.12.119.

The integration follows [KRILIKD-KERNEL at e10e8f9d915ce255a7def4d30cb0b4eb42fff8a1](https://github.com/krilikd-factory/KRILIKD-KERNEL/tree/e10e8f9d915ce255a7def4d30cb0b4eb42fff8a1).
Source is vendored in this tree; kernel builds do not fetch these features
or run remote setup scripts. This is a source change, with no new release
image or device qualification implied by older release records.

## Inputs and configuration

| Feature | Pinned input | Configuration |
| --- | --- | --- |
| BORE | KRILIKD's `0001-linux6.12.37-bore-7.1.0r2.patch`, patch commit `1e28872abe98d1b56b644f3aada9e2f024938238`, plus its 6.12 state/flat/GKI fixups | `CONFIG_SCHED_BORE=y`, `CONFIG_MIN_BASE_SLICE_NS=2000000` |
| USB Arsenal | [ravindu644/USB-Arsenal at 8bbfc5f3c161258ecda8d3607c462acb1d01158d](https://github.com/ravindu644/USB-Arsenal/tree/8bbfc5f3c161258ecda8d3607c462acb1d01158d), `kernel-patches/6.12/0001-pikvm-msd-dvd-support.patch` | Existing configfs, mass storage, HID, NCM, IPv4 NAT and MASQUERADE options remain enabled |
| NoMount | [maxsteeel/nomount at 76dd549067e6b17eab588fd16cb88984cbe1f517](https://github.com/maxsteeel/nomount/tree/76dd549067e6b17eab588fd16cb88984cbe1f517), v2.4.1 kernel directory | `CONFIG_NOMOUNT=y`, selects `CONFIG_KEYS` |

USB Arsenal and NoMount pins match the reference repository's
`.github/known-good.json` Android 16 / 6.12 entry. Its device results concern
that project's kernel and do not qualify this tree.

Original patch SHA-256 values:

```text
BORE: f20d578c9b6575e9ac902aa925925f6392b4815bb77d19df8e288f1f22e58318
USB:  765dcfb6011f8246c48e20e8ce09c7de55a8265cad1e5aa7046e09cd8eb8fb85
```

BORE is by Masahito Suzuki (firelzrd); USB's DVD support originates with
Maxim Devaev, with the Android integration by ravindu644; NoMount is by
maxsteeel. Kernel licensing notices are retained, including NoMount's
kernel-specific GPL-2.0 `fs/nomount/LICENSE`.

## Adaptations and interfaces

BORE retains the reference's out-of-line `bore_ctx`, using the existing
Android KABI reserve slot 8 for its pointer. The context is cleared after
task duplication, allocated for non-idle children, and freed by `free_task`.
The initial task has a static context. The fork allocation error returns
`-ENOMEM` through the existing unwind path. NULL guards cover stateless idle
tasks. Two fair-scheduler hunks were adjusted to the 6.12.119 source, and
the runtime-accounting hook remains after the execution-runtime update.
The reference's removal of the desktop `/proc/bore` monitor is retained.
Use `/proc/sys/kernel/sched_bore` to switch BORE at runtime; it starts enabled.
The min-base-slice debugfs handler and its prototype are guarded by BORE
independently of SMP, avoiding a dangling reference on non-SMP builds.

USB Arsenal adds the mass-storage `cd_as_dvd` LUN attribute and DVD-related
SCSI replies, including large ISO support. The extra bit follows `nofua`
inside the existing bitfield allocation and is hidden from `__GENKSYMS__`,
as in the reference patch. Configuring gadget functions and assigning an
ISO still requires userspace and device support.

NoMount is built as `fs/nomount/nomount.o`. Its control endpoint is the
`nomount` key type and requires `CAP_SYS_ADMIN`. It has no KernelSU/SUSFS
build dependency and requires no VFS core patch. The matching userspace
NoMount/metamodule is separate and is required to configure rules.
The kernel C source is unchanged from the pin. Its Makefile uses a fixed
source revision instead of a nested Git lookup and preserves the kernel's
normal optimization and stack protection; upstream's `-O3` and
`-fno-stack-protector` overrides are omitted. Only header version metadata
is adjusted to report the fixed source revision.

The GitHub build workflow verifies the enabled options in `kernel.config`
extracted from the resulting Image, including the 2 ms BORE minimum slice.

## Validation scope

Local checks passed with GCC 15.2 on ARM64, with warnings treated as errors:

| Check | Result |
| --- | --- |
| Fresh ARM64 `gki_defconfig` resolution | BORE, 2 ms minimum, NoMount, KEYS and all six USB Arsenal gadget/NAT options present |
| Enabled affected objects | `bore`, `core`, `fair`, `build_utility`, `fork`, `exit`, futex `waitwake`, NoMount, `f_mass_storage` and `storage_common` compile |
| Enabled subsystem builds | Entire configured `kernel/sched/`, `fs/nomount/` and `drivers/usb/gadget/function/` compile and produce built-in archives |
| BORE/NoMount disabled | Scheduler, fork, exit, futex and mass-storage objects compile after `olddefconfig` |
| USB SCSI helper harness | CD/DVD profiles, exact/unsupported feature requests, valid/error track and disc-structure replies, buffer sentinels pass with UBSan/bounds instrumentation |
| NoMount provenance/protection | Kernel C source and LICENSE match pin; object retains `__stack_chk_fail` with strong stack protection enabled |
| Workflow | YAML parses; every shell run block passes `bash -n` |
| Source hygiene | `git diff --check` and new-file trailing-whitespace scan pass |

The host GCC checks resolve compiler-dependent GKI options for GCC, including
`LTO_NONE`, without the pinned Android Clang/Rust/CFI/BTF build environment.
They cover compilation and archive construction, not a full kernel link.
The enabled build uses a fresh ARM64 `gki_defconfig`, then the three
directory targets above and `kernel/fork.o`, `kernel/exit.o`,
`kernel/futex/waitwake.o`, with a separate `O=` output directory.

A full pinned-toolchain Kleaf build, symbol-version/KMI comparison,
device boot, scheduler behavior under load, USB host enumeration/ISO boot,
and NoMount runtime operation remain necessary before a device release.
The KABI placement choices alone do not establish stock module compatibility.
