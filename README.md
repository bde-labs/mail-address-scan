# mail-address-scan

Catch email address spellings that two mail parsers can read as two different recipients, before you send.

[![Checks](https://github.com/bde-labs/mail-address-scan/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/mail-address-scan/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

```sh
# Run once without installing
uvx --from git+https://github.com/bde-labs/mail-address-scan mail-address-scan addresses.txt

# Or install the command
pipx install git+https://github.com/bde-labs/mail-address-scan

# Or run from a clone
git clone https://github.com/bde-labs/mail-address-scan.git && cd mail-address-scan
python3 -B -m mail_address_scan samples/plain-ten.txt
bash check    # unit tests plus the sample runs
```

Exit 0:

```console
$ python3 -B -m mail_address_scan samples/plain-ten.txt
plain=10 flagged=0
```

Exit 1:

```console
$ python3 -B -m mail_address_scan samples/ghsa-3q53-domain-comment.txt
line 1 comment: ceo@victim(x).evil
plain=0 flagged=1
```

## Details

Offline allow-list check for email address header values.

It reads a text file (or stdin) with one address per line and reports
whether each value is a plain `local@domain` or `Display Name
<local@domain>`, or uses a spelling that mail parsers can disagree on:
comments, quoted specials, groups, more than one mailbox, or an odd
domain shape.

This is an allow-list of that plain form, not a full RFC 5322 parser. A
flagged address may be legal email. The intended use is to stop and ask
a human before sending to anything flagged. Pass internationalized
domains already converted to `xn--` form. The tool never sends mail and
never looks anything up on the internet.

## Usage

```
python3 -B -m mail_address_scan addresses.txt
python3 -B -m mail_address_scan -
```

Exit 0 means every non-ignored line is plain form. Exit 1 means at least
one line was flagged. Exit 2 means the input could not be read or was
not UTF-8.

Blank lines and lines that start with `#` are ignored.

Samples in `samples/` are synthetic. They use made-up single-label
hosts (`example`, `test`, `victim`, `evil`, `good`, `a`, `b`,
`xn--bcher-kva`) and made-up display
names. No sample names a real mailbox or a real domain.

## Check

```
bash check
```

Run that with this directory as the working directory.

## Contributing

Bug reports and new parser-differential cases are welcome. Open an issue at
https://github.com/bde-labs/mail-address-scan/issues, or start a thread at
https://github.com/bde-labs/mail-address-scan/discussions. Please use
synthetic addresses only, and run `bash check` before you open a pull request.
