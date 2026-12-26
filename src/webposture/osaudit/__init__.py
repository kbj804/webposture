"""Local audit of a Unix server against the KISA guide's server items (U-01 to U-67).

The checks of :mod:`webposture.checks` look at a site from outside, and
:mod:`webposture.serverside` reads a web server's configuration. The KISA guide also has a
Unix server chapter of 67 items about the operating system itself: its accounts, the
permissions of its files, the services it runs, its patch level and its logs. ``webposture
audit`` reads those settings on the machine it runs on and judges the items it can.

Like the server-side inspection, it only reads: it opens no network connection, writes
nothing and changes nothing. It never reads the contents of the shadow password file or any
other secret; it looks at file permissions and at configuration, not at password hashes.
Where a file it needs cannot be read, the item is "could not check" rather than a pass.

The guide covers Solaris, Linux, AIX and HP-UX. This module judges a Linux, Solaris, AIX or
HP-UX host, reading each system's own files; on any other operating system the items are left
"could not check".
"""
