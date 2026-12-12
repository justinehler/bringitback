# Homebrew formula for bib, the BringItBack command-line tool (prebuilt binaries:
# macOS universal and Linux x86_64). Lives in a tap (Formula/bib.rb):
#   brew install justinehler/tap/bib
# Bump with packaging/update-manifests.sh <version>; see packaging/README.md.
class Bib < Formula
  desc "File and partition recovery from the command line (BringItBack CLI)"
  homepage "https://ehler.ca/BringItBack"
  version "0.0.8"
  license "MIT"

  on_macos do
    url "https://github.com/justinehler/bringitback/releases/download/v0.0.8/bib-cli-0.0.8-macos-universal.tar.gz"
    sha256 "fa8376f0c8bb18c7161f0965a045b20e34067de2387feaad9cc7c3fa86923070"
  end

  on_linux do
    on_intel do
      url "https://github.com/justinehler/bringitback/releases/download/v0.0.8/bib-cli-0.0.8-linux-x64.tar.gz"
      sha256 "c9136f16d5e57baf54c419e000068b208bffb83c53fbcef379cdadd4c5411392"
    end
  end

  livecheck do
    url :stable
    strategy :github_latest
  end

  def install
    bin.install "bib"
    man1.install Dir["man/*.1"]
    generate_completions_from_executable(bin/"bib", "completions")
    doc.install "README.md", "cli.md"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/bib --version")
  end
end
