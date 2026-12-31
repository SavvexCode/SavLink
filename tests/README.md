# Tests

Automated tests cover startup, interfaces, discovery, identity, protocol validation, filesystem permissions, and Windows mount behavior.

The Windows `authenticated_filesystem_loopback` end-to-end test also verifies bidirectional operation: two isolated SavLink device processes run share listeners simultaneously, then initiate authenticated filesystem clients in opposite directions at the same time. Both transfers must complete with the expected bytes. This guards against regressions in concurrent host-and-client operation.

The loopback test validates the secure share/client layer. A physical two-PC test is still required to validate simultaneous WinFsp drive mounts, real network adapters, and measured resource use on actual hardware.
