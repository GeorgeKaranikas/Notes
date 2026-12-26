# open()

- open is used in Perl to open file descriptors to read/write on files etc.

- syntax is optimal: open($fd,$mode,$file) or open($fd,$file). Has other forms too but these arethe most relevant.

- When a mode is not specified an attacker can pipe command outputs to the file descriptor

```perl
open(my $fh, $file) or die "cannot open $file";
# $file = "id|" will execute id and pipe the output to $fd
```

