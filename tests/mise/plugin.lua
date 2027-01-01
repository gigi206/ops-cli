-- The functions of the mise plugin in `mise/` that decide something by themselves, run on stand-ins
-- for what mise gives a plugin. Played by `the_mise_plugin_decides_as_it_says`
-- (`src/sandbox/miseplugin.rs`) with Lua 5.1, the one mise embeds: a later one has functions this
-- one lacks, and would hide a call to them.
--
-- arg[1] is the plugin's directory, arg[2] an empty directory to write in.
local plugin, scratch = arg[1], arg[2]
package.path = plugin .. "/lib/?.lua;" .. package.path

-- What mise gives: each command is kept, and run by the shell unless `answers` holds an answer.
local asked, answers = {}, {}
local function run(command)
  asked[#asked + 1] = command
  for pattern, answer in pairs(answers) do
    if command:find(pattern) then return answer end
  end
  local out = assert(io.popen(command))
  local text = out:read("*a")
  out:close()
  return text
end
package.preload.cmd = function() return { exec = run } end
package.preload.file = function()
  return { join_path = function(...) return table.concat({ ... }, "/") end }
end
package.preload.strings = function()
  return { trim_space = function(s) return (s:gsub("^%s+", ""):gsub("%s+$", "")) end }
end
for _, name in ipairs({ "http", "json", "log" }) do
  package.preload[name] = function() return {} end
end
local environment = {}
os.getenv = function(name) return environment[name] end -- luacheck: ignore

local function same(got, wanted, what)
  if got ~= wanted then
    error(string.format("%s: %s where %s is expected", what, tostring(got), tostring(wanted)), 2)
  end
end

local version, platform = require("version"), require("platform")

-- A package as the index describes it: the newest release first, each with its own order of
-- systems.
local function build(system, commit, attribute)
  return { system = system, commit_hash = commit, attribute_path = attribute or "tool" }
end
local pc, arm = ("a1"):rep(20), ("b2"):rep(20)
local releases = {
  { version = "3.0.0-rc1", platforms_summary = "Linux and macOS",
    platforms = { build("aarch64-darwin", "mac3"), build("x86_64-linux", "pc3") } },
  { version = "2.1.0", platforms_summary = "Linux and macOS",
    platforms = { build("x86_64-darwin", "mac21"), build("x86_64-linux", "pc21") } },
  { version = "2.0.0", platforms_summary = "Linux and macOS",
    platforms = { build("x86_64-linux", pc), build("aarch64-linux", arm) } },
  { version = "1.0.0", platforms_summary = "Linux",
    platforms = { build("aarch64-linux", "arm1"), build("x86_64-linux", "pc1") } },
}
require("nixhub").fetch_metadata = function() return true, { releases = releases } end

local cases = {}

function cases.a_request_takes_the_newest_release_built_for_the_machine()
  for _, row in ipairs({
    { "latest", "x86_64-linux", "3.0.0-rc1" }, { "", "x86_64-linux", "3.0.0-rc1" },
    { nil, "x86_64-linux", "3.0.0-rc1" }, { "stable", "x86_64-linux", "2.1.0" },
    { "latest", "aarch64-linux", "2.0.0" }, { "stable", "aarch64-linux", "2.0.0" },
    { "1.0.0", "x86_64-linux", "1.0.0" }, { "stable", "aarch64-darwin", "3.0.0-rc1" },
  }) do
    local wanted, system, found = row[1], row[2], row[3]
    same(version.resolve_version("tool", wanted, system).version, found,
      tostring(wanted) .. " on " .. system)
  end
  -- None of them stable: the newest is what there is.
  local early = { { version = "1.0.0-rc2" }, { version = "1.0.0-rc1" } }
  same(version.resolve_alias("stable", early).version, "1.0.0-rc2", "stable, with none stable")
end

function cases.a_version_without_a_build_for_the_machine_is_refused_by_its_system()
  for wanted, system in pairs({ ["2.1.0"] = "aarch64-linux", latest = "riscv64-linux" }) do
    local ok, why = pcall(version.resolve_version, "tool", wanted, system)
    same(ok, false, wanted)
    same(why:find(system, 1, true) ~= nil, true, why)
  end
end

function cases.the_build_is_the_one_of_the_machine()
  answers["nix build"] = "/nix/store/x-tool\n"
  for system, commit in pairs({
    ["x86_64-linux"] = pc, ["aarch64-linux"] = arm,
  }) do
    local built = require("vsix").from_nixhub("tool", "2.0.0", system)
    same(built.flake_ref, "github:NixOS/nixpkgs/" .. commit .. "#tool", system)
    same(asked[#asked]:find(commit .. "#tool", 1, true) ~= nil, true, asked[#asked])
  end
end

function cases.a_build_the_index_describes_badly_reaches_no_command()
  answers["nix build"] = "/nix/store/x-tool\n"
  local system, listed = "x86_64-linux", releases[3].platforms
  local function given(described)
    releases[3].platforms = { described }
    local before = #asked
    local ok, why = pcall(require("vsix").from_nixhub, "tool", "2.0.0", system)
    releases[3].platforms = listed
    return ok, tostring(why), #asked - before
  end
  for what, described in pairs({
    ["no revision"] = { system = system, attribute_path = "tool" },
    ["a number"] = build(system, 12),
    ["a short one"] = build(system, pc:sub(2)),
    ["a long one"] = build(system, pc .. "a"),
    ["a branch of that length"] = build(system, ("x"):rep(40)),
    ["capitals"] = build(system, pc:upper()),
    ["no attribute"] = { system = system, commit_hash = pc },
    ["an empty attribute"] = build(system, pc, ""),
    ["an attribute with a space"] = build(system, pc, "tool --impure"),
    ["an attribute with a mark"] = build(system, pc, "tool^out"),
    ["an attribute on two lines"] = build(system, pc, "tool\n"),
  }) do
    local ok, why, commands = given(described)
    same(ok, false, what)
    same(why:find("no usable build of tool@2.0.0", 1, true) ~= nil, true, why)
    same(commands, 0, what .. ": the commands run")
  end
  same(given(build(system, pc, "python3Packages.tool_2-x+y")), true, "an attribute path")
end

function cases.mise_lists_the_versions_built_for_the_machine_the_newest_last()
  PLUGIN = {} -- luacheck: ignore
  dofile(plugin .. "/hooks/backend_list_versions.lua")
  answers["^uname %-m$"] = "x86_64\n"
  for _, row in ipairs({
    { { osType = "Linux", archType = "amd64" }, "1.0.0 2.0.0 2.1.0 3.0.0-rc1" },
    { { osType = "linux", archType = "arm64" }, "1.0.0 2.0.0" },
    { { osType = "linux", arch = "arm64" }, "1.0.0 2.0.0" },
    { { osType = "linux" }, "1.0.0 2.0.0 2.1.0 3.0.0-rc1" },
    { { osType = "darwin", archType = "arm64" }, "3.0.0-rc1" },
  }) do
    RUNTIME = row[1] -- luacheck: ignore
    local listed = PLUGIN:BackendListVersions({ tool = "tool" }).versions
    same(table.concat(listed, " "), row[2], platform.current_system())
  end
end

function cases.a_temporary_directory_is_removed_and_gives_back_what_was_made_in_it()
  local tempdir = require("tempdir")
  for _, base in ipairs({ false, scratch }) do
    environment.TMPDIR = base or nil
    local made
    local one, none, two = tempdir.with_temp_dir("case", function(dir)
      made = dir
      same(run("test -d '" .. dir .. "' && echo there"), "there\n", dir)
      return 1, nil, 2
    end)
    same(one, 1, "the first value")
    same(none, nil, "the second value")
    same(two, 2, "the third value")
    same(made:sub(1, #(base or "/tmp")), base or "/tmp", "the base")
    same(run("test -e '" .. made .. "' || echo gone"), "gone\n", made)
    local ok, why = pcall(tempdir.with_temp_dir, "case", function(dir)
      made = dir
      error("the cause")
    end)
    same(ok, false, "an error")
    same(why:find("the cause", 1, true) ~= nil, true, why)
    same(run("test -e '" .. made .. "' || echo gone"), "gone\n", made)
  end
  environment.TMPDIR = nil
end

function cases.the_environment_is_kept_until_what_it_was_made_from_changes()
  local key = require("utils")._compute_cache_key
  local function write(name, text)
    local f = assert(io.open(scratch .. "/" .. name, "w"))
    f:write(text)
    f:close()
  end
  write("flake.nix", "{}")
  write("flake.lock", "a")
  write("other.lock", "a")
  local function now(lock) return key(scratch, scratch .. "/" .. lock, ".#default", "default") end
  local first = now("other.lock")
  same(type(first), "string", "a key")
  same(now("other.lock"), first, "nothing changed")
  write("flake.lock", "b")
  same(now("other.lock"), first, "a lock file the environment is not made from")
  write("other.lock", "b")
  local second = now("other.lock")
  same(second ~= first, true, "the lock file it is made from")
  write("shell.nix", "{}")
  same(now("other.lock") ~= second, true, "a nix file")
end

local failed = false
for name, case in pairs(cases) do
  local ok, why = pcall(case)
  print((ok and "ok " or "FAILED ") .. name .. (ok and "" or ": " .. tostring(why)))
  failed = failed or not ok
end
os.exit(failed and 1 or 0)
