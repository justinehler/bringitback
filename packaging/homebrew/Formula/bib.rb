# Homebrew formula for bib, the BringItBack command-line tool (prebuilt binaries:
# macOS universal and Linux x86_64). Lives in a tap (Formula/bib.rb):
#   brew install justinehler/tap/bib
# Bump with packaging/update-manifests.sh <version>; see packaging/README.md.
class Bib < Formula
  desc "File and partition recovery from the command line (BringItBack CLI)"
  homepage "https://ehler.ca/BringItBack"
  version "0.1.0"
  license "MIT"

  on_macos do
    url "https://github.com/justinehler/bringitback/releases/download/v0.1.0/bib-cli-0.1.0-macos-universal.tar.gz"
    sha256 "7d41d22fcf3191cc1d4cf592f8fb47d004bba5393cd357225668423fc41aa3c9"
  end

  on_linux do
    on_intel do
      url "https://github.com/justinehler/bringitback/releases/download/v0.1.0/bib-cli-0.1.0-linux-x64.tar.gz"
      sha256 "4fc42932a14edd29577b79747cb7316fc13948bd9c478aa188060327eb7993d6"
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
