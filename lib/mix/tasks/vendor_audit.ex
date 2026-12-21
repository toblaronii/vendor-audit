defmodule Mix.Tasks.VendorAudit do
  @shortdoc "Checks vendored Hex packages for known advisories"
  @moduledoc """
  Checks the vendored packages against OSV and prints any advisories.

      mix vendor_audit [path]

  Reads `static/vendored_packages.json` unless a path is given.
  """
  use Mix.Task

  @requirements ["app.start"]

  @impl Mix.Task
  def run([]), do: VendorAudit.audit()
  def run([path]), do: VendorAudit.audit(path)
end
