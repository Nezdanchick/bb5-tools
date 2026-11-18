# Shared Symbian build backend

`e32.py` converts ARM ELF/raw images to EKA2 E32 executables or LDDs.
`sisx.py` builds and signs model-agnostic SISX packages from JSON manifests.
The project using this backend owns its compiler inputs, IDs, package manifest,
payloads, and generated `build/` directory.

`bb5-loader/Makefile` calls these scripts directly; its old duplicate E32 and
SISX implementations have been removed. `bb5-tools` also exposes generic
`make e32` and `make sisx` targets and uses the SISX generator for its AppArc
UID launcher package.

The SISX builder creates a local DSA development certificate in the consuming
project's `build/cert/`. Packages signed with that certificate may need to be
trusted on a phone before silent installation succeeds.
