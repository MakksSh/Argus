# Argus Repository Instructions

This is the public source worktree for Argus. Keep private project memory, owner coordination, and host-specific secrets out of this repository.

Before implementation, use the project brief supplied by the owner or task context. Implement the CLI prototype first: use synthetic local fixtures, pin and verify Xray/libXray compatibility, and establish real TCP and UDP SOCKS5 traffic before adding later subsystems. Do not alter the live home network during development.

Only add files that serve an accepted milestone. Do not claim hardware, subscription-provider, or real traffic validation unless it was actually performed; identify NanoPi checks as pending until then.