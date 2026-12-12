# Homebrew cask for the BringItBack desktop app (macOS universal DMG).
# Lives in a tap (github.com/justinehler/homebrew-tap, Casks/bringitback.rb):
#   brew install --cask justinehler/tap/bringitback
# Bump with packaging/update-manifests.sh <version>; see packaging/README.md.
cask "bringitback" do
  version "0.0.8"
  sha256 "62dbad295e3a9e57c738ccfe7d38dc6b0e58ee0cbfe00622f5ff165b21049785"

  url "https://github.com/justinehler/bringitback/releases/download/v#{version}/BringItBack-#{version}-macos-universal.dmg",
      verified: "github.com/justinehler/bringitback/"
  name "BringItBack"
  desc "Free, open-source file and partition recovery"
  homepage "https://ehler.ca/BringItBack"

  livecheck do
    url :url
    strategy :github_latest
  end

  # Uncomment once a release with the signed in-app updater is out, so `brew upgrade`
  # leaves updates to the app itself.
  # auto_updates true
  depends_on macos: ">= :big_sur"

  app "BringItBack.app"

  zap trash: [
    "~/Library/Application Support/com.justinehler.bringitback",
    "~/Library/Caches/com.justinehler.bringitback",
    "~/Library/HTTPStorages/com.justinehler.bringitback",
    "~/Library/Preferences/com.justinehler.bringitback.plist",
    "~/Library/Saved Application State/com.justinehler.bringitback.savedState",
    "~/Library/WebKit/com.justinehler.bringitback",
  ]
end
