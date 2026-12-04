This example provides a zone where two RRsets hash to values
that place those two RRsets in adjcacent leaf nodes, under 
the same level-2 node.

example.com.        300     IN      AAAA    2606:4700:10::1cfc:6b65
has a SHA-384 hash of CE2EA1FD993262B2D54A108A3C00EB0DD93A5657C1E68A113918F2775037A1D09AEF15F475986F38084662F204E136EE
which places it at level-1 branch 206 and level-2 branch 46

example.com.        300     IN      A       192.168.3.150
has a SHA-384 hash of CE2EACFBE13192E279CCD583DAF440B9014C8283508B1BC20B3C386E6F8197324A911C0F8F7E645F2FCB2E773CBCF973
which places it at level-1 branch 206 and level-2 branch 46

example.com.        300     IN      SOA     mname.example.com. rname.example.com. 1 3600 7200 43200 300
has a SHA-384 hash of B5EE62F73B9094B4B0E1FCF899FADBD55972359A355C82C924CEA28A1B73959ECA9D6D00670FF32A873B8AD03721A181
which places it at level-1 branch 181 and level-2 branch 238

example.com.        60      IN      NS      ns1.foo.example.
has a SHA-384 hash of 089AAD19F7AE6D16D4BBA103E784AA8F0E2818E56921C4395F59EC80A3C4C85610D50D7D5B3A1DD78C51C0ED5A9F45CC
which places it at level-1 branch 8 and level-2 branch 154

