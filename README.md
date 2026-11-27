# Foxhole for iOS

This folder contains a SwiftUI iPhone/iPad app and a Network Extension that calls the shared Rust VPN engine.

## Build on macOS

Install Xcode with iOS device and simulator SDKs, Rust, and XcodeGen (`brew install xcodegen`). From this directory run:

```sh
./build-apple.sh
open Foxhole.xcodeproj
```

Select your Apple development team in Xcode, then build the `Foxhole` scheme for a connected iPhone. iOS VPN extensions require the Network Extension entitlement and a signed development profile. Simulator builds can compile the project, but an actual VPN connection needs a real device.

Sign-in uses `ASWebAuthenticationSession` and PKCE. The Mozilla access token is stored in Keychain and shared only with the tunnel extension. Location lookup, ping sorting, exit IP checks, byte counters, per-second traffic rates, and packet routing call the Rust core. Domain and Shield rules apply inside the tunnel; `tun direct IP/PREFIX` rules become Network Extension excluded routes for IPv4 and IPv6. The system kill switch is unavailable on iOS and is rejected during validation.

This Linux environment cannot run Xcode, sign an iOS app, or install it on an iPhone. The iOS source therefore still needs a Mac build and on-device validation.
