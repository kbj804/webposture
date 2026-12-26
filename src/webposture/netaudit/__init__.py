"""Local audit of a network device's configuration against the KISA guide's network-device
chapter (N-01 to N-38).

The guide's network-device chapter has 38 items about a router or switch: its accounts,
remote access, patch level, logs and the services it runs. ``webposture net-audit`` reads a
saved ``show running-config`` and judges the items it can. It is file-based: it opens no
connection to a device, writes nothing and changes nothing, and it never copies a password
or SNMP community string into the result.

Only Cisco IOS is judged so far. The guide also covers Alteon, Passport, Juniper and
PIOLINK, but it gives no configuration keys for them, so they need their own parser. Items
that turn on an organisation's policy, the network topology, whether a service is needed, or
an up-to-date version are left "needs review".
"""
