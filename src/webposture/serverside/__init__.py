"""Checks that read the web server's own configuration, on the server.

The checks of :mod:`webposture.checks` look at a site from outside. Nineteen items of the
KISA guide cannot be judged that way: they are about what the configuration files say, who
may read them and which account the server runs as. ``webposture inspect`` answers those
by reading the configuration of Nginx, Apache HTTP Server, Tomcat and IIS on the machine it
runs on.

Nothing here opens a network connection and nothing is written to the server. No domain is
scanned, so the ownership check that stands in front of every scan is neither used nor
weakened: whoever can read these files is already on the server.
"""
