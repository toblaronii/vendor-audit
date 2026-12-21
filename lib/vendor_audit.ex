defmodule VendorAudit do
  @query_batch_url "https://api.osv.dev/v1/querybatch"
  @packages_path "static/vendored_packages.json"

  @doc """
  Checks every package in the vendored packages file against OSV and prints
  the ones that have advisories.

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

    print_report(findings, length(queries))
  end

  defp print_report([], total) do
    IO.puts("No advisories found across #{total} packages.")
  end

  defp print_report(findings, total) do
    IO.puts("#{length(findings)} of #{total} packages have advisories:\n")

    for {name, version, ids} <- findings do
      IO.puts("#{name} #{version}")
      Enum.each(ids, &IO.puts("  - #{&1}"))
      IO.puts("")
    end

    :ok
  end
end
