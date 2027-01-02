# SPDX-License-Identifier: GPL-2.0-only
# NoMount 76dd549067e6b17eab588fd16cb88984cbe1f517, vendored in-tree.
# Keep normal kernel optimization and stack protection. Upstream's standalone
# Makefile overrides both and derives a revision count from a nested Git repo.
obj-$(CONFIG_NOMOUNT) += nomount.o
ccflags-y += -std=gnu11 -Wno-declaration-after-statement
ccflags-y += -DNOMOUNT_SOURCE_REVISION=\"76dd549067e6\"

ifeq ($(shell grep -qE '\(\*[[:space:]]*__get\)' $(srctree)/include/linux/xattr.h 2>/dev/null && echo 1 || echo 0),1)
ccflags-y += -DNM_HAS_XATTR__GET
endif

# Older kernels may backport the four-argument statx/getattr API.
ifeq ($(shell grep -qE 'vfs_getattr_nosec([^;]*,){3}' $(srctree)/include/linux/fs.h 2>/dev/null && echo 1 || echo 0),1)
ccflags-y += -DNM_HAS_GETATTR_REQUEST_MASK
endif

# Some downstream kernels remove ->iterate from file_operations while
# keeping an older LINUX_VERSION_CODE. Detect the field signature directly.
ifeq ($(shell grep -w iterate $(srctree)/include/linux/fs.h 2>/dev/null | grep -q dir_context && echo 1 || echo 0),1)
ccflags-y += -DNM_HAS_ITERATE
endif
