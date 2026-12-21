defmodule VendorAudit do
  @query_batch_url "https://api.osv.dev/v1/querybatch"
  @vulns_url "https://api.osv.dev/v1/vulns/"
  @packages_path "static/vendored_packages.json"

  @doc """
  Checks every package in the vendored packages file against OSV and prints
  the ones that have advisories, with each advisory's summary and aliases.

  The file is an OSV batch query body with one query per Hex package, e.g.
  `{"queries": [{"package": {"name": "plug"}, "version": "1.16.1"}]}`.
  The ecosystem is left out of the file and added here, since it's always Hex.
  """
  def audit(path \\ @packages_path) do
    %{"queries" => queries} = path |> File.read!() |> JSON.decode!()

    queries = Enum.map(queries, &put_in(&1, ["package", "ecosystem"], "Hex"))

    %{"results" => results} =
      Req.post!(@query_batch_url, json: %{queries: queries}, http_errors: :raise).body

    # OSV returns one result per query, in the same order we sent them.
    findings =
      for {%{"package" => %{"name" => name}, "version" => version}, result} <-
            Enum.zip(queries, results),
          vulns = Map.get(result, "vulns", []),
          vulns != [] do
        {name, version, Enum.map(vulns, & &1["id"])}
      end

    details =
      findings
      |> Enum.flat_map(fn {_name, _version, ids} -> ids end)
      |> Enum.uniq()
      |> fetch_details()

    print_report(findings, details, length(queries))
  end

  # The batch response only has IDs, so look each advisory up for its summary.
  # Returns %{id => vulnerability}.
  defp fetch_details(ids) do
    ids
    |> Task.async_stream(&{&1, Req.get!(@vulns_url <> &1, http_errors: :raise).body},
      max_concurrency: 8,
      timeout: 30_000
    )
    |> Map.new(fn {:ok, {id, vuln}} -> {id, vuln} end)
  end

  defp print_report([], _details, total) do
    IO.puts("No advisories found across #{total} packages.")
  end

  defp print_report(findings, details, total) do
    IO.puts("#{length(findings)} of #{total} packages have advisories:\n")

    for {name, version, ids} <- findings do
      IO.puts("#{name} #{version}")

      for id <- ids do
        vuln = details[id]
        aliases = vuln["aliases"] || []

        IO.puts("  - #{id}#{if aliases != [], do: " (#{Enum.join(aliases, ", ")})"}")
        IO.puts("    #{vuln["summary"] || "(no summary)"}")
      end

      IO.puts("")
    end

    :ok
  end
end
