"""The local Windows server audit (``webposture windows-audit``).

It reads this host's Windows settings and judges the KISA guide's Windows server items
(W-01 to W-64) that webposture builds so far. The account-management category is built; the
other categories are left "could not check" with a note until they are built. The audit
reads only: it changes nothing, and it never reads a password hash or other secret value
into the result.
"""
