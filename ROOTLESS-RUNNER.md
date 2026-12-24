# Experimental Linux runner: qualification, not availability

The CLI intentionally does not enable this backend. Its protocol/unit tests
are not evidence of a working container or of model quality. It has not yet
passed a real positive qualification on a supported host. Do not treat this
module as an alternate backend for the held native WASI profile.

The Python module `harness.podman_runner.PodmanRunner` accepts a trusted
owner-selected **local image config ID** (`sha256:` plus 64 hex digits, not a
tag), an exact mapping from case ID to permitted argv, and the input project
root. It binds a fresh copy of vetted existing files read-only; the original,
expected answers, host home and container socket are never mounted. Inputs and
outputs are through pipes. Non-default mount sources, non-rootless engines,
missing digest or unexpected OCI layouts are rejected. Within the container a
trusted Python preflight checks the actual UID/GID, isolated namespaces,
capabilities, syscall filtering, read-only surfaces, and effective resource
limits before starting the authorized command. The host also checks the
recorded exit outcome; launcher failure, truncation and uncertainty are not
accepted as normal exits. A new container is made for each observation, and
containers are identified by full returned ID or a private name with matching
run label. This is single-user Linux container isolation, not a multi-tenant
sandbox or a guarantee against kernel vulnerabilities.

The narrow candidate profile requires local distro-owned Podman and crun
under /usr/bin, a system-owned packaged seccomp profile, dedicated rootless
v2 controllers (CPU, memory/swap and pids), existing standard rootless
storage, and a trusted Linux image with /usr/bin/python3 and stdlib. Mount
layout, namespace and cgroup differences can make a legitimate installation
ineligible. Unknown means denied: do not remove checks, add privileges or
switch to host execution just to make it pass. Crash before cleanup may leave
private staging files or a stopped container; this module does not promise
persistent crash garbage collection or durable resume. Wall limits bound a
started container independently of the caller.

**Opt-in qualification for a future supported host, using only a built-in,
benign echo fixture:** Set `WEAK_HARNESS_PODMAN_SELFTEST=yes` and
`WEAK_HARNESS_PODMAN_TEST_IMAGE=sha256:<approved-local-image-config-id>`.
From the source tree run `PYTHONPATH=src python3 -m unittest discover -s tests
-p test_podman_runner.py -v`. A skipped optional test is **not** a successful
qualification. Before wiring into a release, observe a live good case and
negative profile rejection on the intended runtime and independently review
the effective settings. Windows native, macOS Podman machine and WSL
execution backends have not been verified. Use the portable static bundle
interface for analysis without executing code.
