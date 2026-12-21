# VendorAudit

Small POC for auditing packages. We keep track of packages that we move into our own codebase in a JSON file `static/vendored_packages.json` which we use to query OSV for advisories.

## Usage

```sh
mix deps.get
mix vendor_audit
```

This prints the packages that have advisories, along with the advisory IDs. Pass a path to audit a different file: `mix vendor_audit path/to/packages.json`.

## References

- [notion doc](https://app.notion.com/p/duffel/How-does-mix-hex-audit-work-43d15ea949aa8041b605fba50bc74bd7?source=copy_link)
- [OSV API Docs](https://google.github.io/osv.dev/post-v1-querybatch/)
