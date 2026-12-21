# VendorAudit

Small POC for auditing packages. We keep track of packages that we move into our own codebase in a JSON file `static/vendored_packages.json` which we use to query OSV for advisories.

Kind of a redundant experiment since if we're keeping track of vendored packages in a json file anyway we could just use the Hex API or hex.audit to find out the information anyway...

## Usage

```sh
mix deps.get
mix vendor_audit
```

This prints the packages that have advisories, along with the advisory IDs. Pass a path to audit a different file: `mix vendor_audit path/to/packages.json`.

## Going Further

This is just some initial research. Further additions could include stuff like:
- The OSV API also gives us data like which version of the package the OSV was fixed in if there is one. 
- De-duplicating EEF-CVE-… and GHSA-… entries
- A better way of generating or maintaining the `vendored_packages.json` file.
- Use the Hex API for retired packages...


## References

- [notion doc](https://app.notion.com/p/duffel/How-does-mix-hex-audit-work-43d15ea949aa8041b605fba50bc74bd7?source=copy_link)
- [OSV API Docs](https://google.github.io/osv.dev/post-v1-querybatch/)
