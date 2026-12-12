# Security Policy

JS Secret Hunter is a defensive auditing tool. Only scan sites you own or
have explicit written authorization to test (for example, an in-scope bug
bounty program). The `--i-am-authorized` flag is a deliberate guardrail,
not a legal shield.

Findings are redacted to a short prefix. If you find a real secret, rotate
it immediately and move it server-side; do not use it beyond confirming
exposure within your authorization.

To report a vulnerability in JS Secret Hunter itself, open a private
security advisory on GitHub or contact the maintainer.
