# Application updates

Installation stores an explicit update-check preference, disabled by default. There is no background updater in this version.

The eventual implementation should check only the project's public GitHub release metadata when enabled. The release repository URL must be verified before it is configured. No Codewhere account or privileged credential may be required. Disabled installations must make no update requests; offline failures must not block startup or discovery.

Show the available version and release notes before a user chooses to install. Match OS and CPU architecture, verify a signed release manifest and executable checksum, download beside the existing executable, and atomically replace only after verification. Retain the previous version for rollback. Never execute an installer from an unverified URL. Windows file locking needs a dedicated replacement step after the running executable exits. Prefer explicit updates over a resident service.

Publication, release signing, version policy, installer packaging and rollback tests remain required before enabling update checks. The build workflow currently creates executable artifacts only.
