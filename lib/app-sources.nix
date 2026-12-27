# lib/app-sources.nix — an app's source repository, declared in its JSON beside its options.
#
#   apps/odoo-acme.json
#   {
#     "source": { "url": "git+https://github.com/OWNER/odoo-acme.git?ref=main&submodules=1" },
#     "odoo": { "hostname": "erp.acme.example" }
#   }
#
#   source.url      the flake reference. Left out when another app, or an input written by
#                   hand in flake.nix, already declares the input
#   source.input    the flake input's name; the app's own by default. Two apps that name
#                   one input share it
#   source.follows  input -> what it follows, in place of the kind's own (`follows` below)
#
# Nix reads a flake's `inputs` before it evaluates anything and takes only literals
# there, so flake.nix cannot import them from the JSON. `avc app inputs` writes them into
# flake.nix instead, between two marker lines, from `render`; the site's merge gate
# builds `check`, which fails unless that block is what the JSON calls for. The inputs
# are then ordinary ones: flake.lock, its updates, previews and the cluster-ci Worker
# see no difference.
#
# `render` reads apps/*.json and nothing else. A .nix app is a function of `inputs`, so
# reading one could need the very input that is still to be written.
#
# `apply` is the other half (modules/apps.nix): the package and the preview settings that
# follow from the source, as defaults.
{ lib, githubRepos }:
rec {
  begin = "# BEGIN app inputs";
  end = "# END app inputs";

  # The kinds built from a project's flake, and what such a project follows, so that it is
  # built with the library's payload flake (lib/project-inputs.nix). A Bedrock site has no
  # nixpkgs input of its own.
  follows = {
    odoo = {
      nixpkgs = "nixpkgs";
      odoo-nix = "cluster/odoo-nix";
    };
    frappe = {
      nixpkgs = "nixpkgs";
      frappe-nix = "cluster/frappe-nix";
    };
    wordpress.wordpress-nix = "cluster/wordpress-nix";
  };

  kindsOf = app: lib.filter (k: app ? ${k}) (lib.attrNames follows);

  # An app's `source`, checked, with its defaults; null when it has none.
  sourceOf =
    name: app:
    let
      s = app.source;
      fail = msg: throw "apps/${name}.json: ${msg}";
      unknown = lib.attrNames (
        removeAttrs s [
          "url"
          "input"
          "follows"
        ]
      );
      input = s.input or name;
      kinds = kindsOf app;
      isName = n: builtins.isString n && builtins.match "[A-Za-z_][A-Za-z0-9_-]*" n != null;
    in
    if !(app ? source) then
      null
    else if !builtins.isAttrs s then
      fail "source is an object: { \"url\": \"…\" }."
    else if unknown != [ ] then
      fail "source has no ${lib.concatStringsSep ", " unknown}: it takes url, input and follows."
    else if !isName input then
      fail "${builtins.toJSON input} is not a flake input's name. Set source.input."
    else if
      lib.elem input [
        "self"
        "cluster"
        "nixpkgs"
      ]
    then
      fail "source.input cannot be ${input}, which is the site's own."
    else if s ? url && !builtins.isString s.url then
      fail "source.url is a flake reference, as a string."
    else if s ? follows && !(s ? url) then
      fail "source.follows goes with source.url, in the app that declares the input."
    else if
      s ? follows
      && !(
        builtins.isAttrs s.follows
        && lib.all isName (lib.attrNames s.follows)
        && lib.all builtins.isString (lib.attrValues s.follows)
      )
    then
      fail "source.follows maps an input's name to what it follows, both strings."
    else if s ? url && !(s ? follows) && lib.length kinds != 1 then
      fail "it names no kind built from a project (${lib.concatStringsSep ", " (lib.attrNames follows)}), so set source.follows to what the input follows ({ } for nothing)."
    else
      {
        inherit input;
        url = s.url or null;
        follows = if s ? url then s.follows or follows.${lib.head kinds} else null;
      };

  read = appsDir: f: builtins.fromJSON (builtins.readFile (appsDir + "/${f}"));

  # input -> { url; follows; }, for every app that is not switched off: the repository of
  # one that is may not exist yet.
  inputsOf =
    appsDir:
    let
      entries = if appsDir != null && builtins.pathExists appsDir then builtins.readDir appsDir else { };
      apps = lib.mapAttrs' (f: _: lib.nameValuePair (lib.removeSuffix ".json" f) (read appsDir f)) (
        lib.filterAttrs (f: kind: kind == "regular" && lib.hasSuffix ".json" f) entries
      );
      declared = lib.filter (s: s != null && s.url != null) (
        lib.mapAttrsToList (
          name: app:
          let
            s = sourceOf name app;
          in
          if app.enable or true && s != null then s // { app = name; } else null
        ) apps
      );
      agree =
        input: all:
        let
          values = lib.unique (map (s: { inherit (s) url follows; }) all);
        in
        if lib.length values == 1 then
          lib.head values
        else
          throw "${
            lib.concatMapStringsSep " and " (s: "apps/${s.app}.json") all
          } declare the input ${input} differently. Give its url and follows in one of them, and source.input alone in the rest.";
    in
    lib.mapAttrs agree (lib.groupBy (s: s.input) declared);

  # The block's text, as nixfmt leaves it. Empty when no app declares a source.
  render =
    appsDir:
    let
      str = lib.strings.escapeNixString;
    in
    lib.concatStringsSep "\n" (
      lib.mapAttrsToList (
        name: i:
        "    ${name} = {\n"
        + "      url = ${str i.url};\n"
        + lib.concatStrings (
          lib.mapAttrsToList (n: to: "      inputs.${n}.follows = ${str to};\n") i.follows
        )
        + "    };\n"
      ) (inputsOf appsDir)
    );

  # The text between the markers of a flake.nix; null without them.
  blockOf =
    text:
    let
      lines = lib.splitString "\n" text;
      at = marker: lib.lists.findFirstIndex (l: lib.hasPrefix marker (lib.trim l)) null lines;
      from = at begin;
      to = at end;
    in
    if from == null || to == null || to < from then
      null
    else
      lib.concatMapStrings (l: l + "\n") (lib.sublist (from + 1) (to - from - 1) lines);

  # The merge gate's check. A site with no sources needs no markers.
  check =
    {
      pkgs,
      directory,
      appsDir,
    }:
    let
      path = "${toString directory}/flake.nix";
      block = if builtins.pathExists path then blockOf (builtins.readFile path) else null;
      want = render appsDir;
    in
    pkgs.runCommand "app-inputs" { } (
      if (if block == null then "" else block) == want then
        "touch $out"
      else
        ''
          echo ${lib.escapeShellArg "flake.nix does not declare the inputs that apps/*.json call for. Run `avc app inputs` and commit flake.nix and flake.lock."} >&2
          echo ${lib.escapeShellArg "wanted between `${begin}` and `${end}`:\n${want}"} >&2
          exit 1
        ''
    );

  # What a preview overrides the input with (`preview.inputUrl`), from its url: the same
  # reference at the pull request's branch and commit. null = the option's own default.
  previewUrl =
    url:
    let
      parts = lib.splitString "?" url;
      base = lib.head parts;
      kept = lib.filter (p: p != "" && !(lib.hasPrefix "ref=" p) && !(lib.hasPrefix "rev=" p)) (
        lib.splitString "&" (lib.concatStringsSep "?" (lib.tail parts))
      );
    in
    if lib.hasPrefix "git+" url then
      "${base}?${
        lib.concatStringsSep "&" (
          [
            "ref={ref}"
            "rev={rev}"
          ]
          ++ kept
        )
      }"
    else if lib.hasPrefix "github:" url && kept != [ ] then
      "github:${githubRepos.repoOf url}/{rev}?${lib.concatStringsSep "&" kept}"
    else
      null;

  # An app's JSON as a clusterApps entry: `source` taken out, and what follows from it put
  # in as defaults, which the JSON itself or a .nix of the same name overrides.
  apply =
    { inputs, appsDir }:
    name: app:
    let
      s = sourceOf name app;
      # The url may be the other app's that shares the input.
      url = if s.url != null then s.url else (inputsOf appsDir).${s.input}.url or null;
      repo = if url == null then null else githubRepos.repoOf url;
      flake =
        inputs.${s.input}
          or (throw "apps/${name}.json: this flake has no input ${s.input}. Run `avc app inputs`, which writes it from source.url.");
      pullUrl = if repo == null then null else previewUrl url;
    in
    if s == null then
      app
    else
      removeAttrs app [ "source" ]
      // lib.genAttrs (kindsOf app) (
        k: { package = lib.mkDefault flake.packages.x86_64-linux.default; } // app.${k}
      )
      // {
        preview = {
          input = lib.mkDefault s.input;
        }
        // lib.optionalAttrs (repo != null) { repo = lib.mkDefault repo; }
        // lib.optionalAttrs (pullUrl != null) { inputUrl = lib.mkDefault pullUrl; }
        // app.preview or { };
      };
}
