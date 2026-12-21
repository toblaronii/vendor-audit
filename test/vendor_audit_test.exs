defmodule VendorAuditTest do
  use ExUnit.Case
  doctest VendorAudit

  test "greets the world" do
    assert VendorAudit.hello() == :world
  end
end
