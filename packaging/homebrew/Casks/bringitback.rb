# Homebrew cask for the BringItBack desktop app (macOS universal DMG).
# Lives in a tap (github.com/justinehler/homebrew-tap, Casks/bringitback.rb):
#   brew install --cask justinehler/tap/bringitback
# Bump with packaging/update-manifests.sh <version>; see packaging/README.md.
cask "bringitback" do
  version "0.1.0"
  sha256 "9986f24db93df2c8889f11d6a8b704f2de18265f7c05ee2aa81c8000b1dccc6b"

  url "https://github.com/justinehler/bringitback/releases/download/v#{version}/BringItBack-#{version}-macos-universal.dmg",
      verified: "github.com/justinehler/bringitback/"
  name "BringItBack"
  desc "Free, open-source file and partition recovery"
  homepage "https://ehler.ca/BringItBack"

  livecheck do
    url :url
    strategy :github_latest
  end

  auto_updates true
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
