import SwiftUI

@main
struct FoxholeApp: App {
    @StateObject private var model = FoxholeModel()

    var body: some Scene {
        WindowGroup {
            FoxholeView(model: model)
                .preferredColorScheme(.dark)
        }
    }
}

private struct FoxholeView: View {
    @ObservedObject var model: FoxholeModel
    @State private var routingExpanded = false
    @State private var ruleAction = "proxy vpn"
    @State private var ruleTarget = ""

    private let ruleActions = [
        ("VPN", "proxy vpn"), ("Direct", "proxy direct"), ("Block", "proxy block"),
        ("Bypass IP", "tun direct"), ("Shield allow", "shield allow"), ("Shield block", "shield block")
    ]

    private let background = Color(red: 16, green: 19, blue: 17)
    private let panel = Color(red: 25, green: 29, blue: 26)
    private let green = Color(red: 168, green: 237, blue: 104)
    private let muted = Color(red: 146, green: 155, blue: 148)

    var body: some View {
        GeometryReader { _ in
            VStack(spacing: 16) {
                header
                connectionCard
                ipCard
                locationsCard
                    .frame(maxHeight: .infinity, alignment: .top)
                routingCard
                accountCard
                if !model.message.isEmpty {
                    Text(model.message)
                        .font(.footnote)
                        .foregroundStyle(muted)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.horizontal, 4)
                }
            }
            .padding(.horizontal, 18)
            .padding(.top, 14)
            .padding(.bottom, 10)
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
        }
        .background(background.ignoresSafeArea())
    }

    private var header: some View {
        HStack(spacing: 12) {
            Text("f")
                .font(.system(size: 22, weight: .bold, design: .rounded))
                .foregroundStyle(background)
                .frame(width: 42, height: 42)
                .background(green, in: RoundedRectangle(cornerRadius: 13))
            VStack(alignment: .leading, spacing: 2) {
                Text("foxray").font(.system(size: 21, weight: .bold))
                Text(model.connected ? "Connected" : "Private connection")
                    .font(.footnote).foregroundStyle(muted)
            }
            Spacer()
            Circle().fill(model.connected ? green : muted.opacity(0.45)).frame(width: 9, height: 9)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var connectionCard: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack {
                VStack(alignment: .leading, spacing: 4) {
                    Text(model.connected ? "Protected" : "VPN")
                        .font(.system(size: 20, weight: .semibold))
                    Text(connectionLocation)
                        .font(.subheadline).foregroundStyle(muted)
                }
                Spacer()
                Image(systemName: model.connected ? "checkmark.shield.fill" : "shield")
                    .font(.system(size: 26, weight: .medium))
                    .foregroundStyle(model.connected ? green : muted)
                    .accessibilityHidden(true)
            }
            Button(action: model.toggleConnection) {
                HStack(spacing: 8) {
                    if model.busy || model.connecting { ProgressView().tint(background) }
                    else { Image(systemName: model.connected ? "power" : "bolt.fill") }
                    Text(model.connected ? "Disconnect" : model.connecting ? "Cancel connection" : "Connect")
                }
                .font(.system(size: 16, weight: .semibold))
                .foregroundStyle(background)
                .frame(maxWidth: .infinity, minHeight: 52)
                .background(green, in: RoundedRectangle(cornerRadius: 14))
            }
            .disabled(model.busy)
            .accessibilityHint(model.connected ? "Disconnect from the VPN" : "Connect using the selected location")
        }
        .padding(18)
        .background(panel, in: RoundedRectangle(cornerRadius: 20))
    }

    private var ipCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("Exit IP", systemImage: "network")
                    .font(.headline)
                Spacer()
                Button(action: model.refreshIP) {
                    Image(systemName: "arrow.clockwise")
                        .font(.system(size: 15, weight: .semibold))
                        .frame(width: 40, height: 40)
                        .background(background, in: RoundedRectangle(cornerRadius: 12))
                }
                .disabled(!model.connected)
                .accessibilityLabel("Refresh exit IP")
            }
            Text(model.connected && !model.exitIP.isEmpty ? model.exitIP : "—")
                .font(.system(size: 24, weight: .semibold, design: .rounded).monospaced())
                .textSelection(.enabled)
            HStack {
                Label(model.connected ? model.exitPlace : "Not connected", systemImage: "mappin.and.ellipse")
                Spacer(minLength: 8)
                if model.connected { Text(model.exitNetwork).lineLimit(1) }
            }
            .font(.footnote)
            .foregroundStyle(muted)
            if model.connected {
                HStack(spacing: 12) {
                    VStack(alignment: .leading, spacing: 4) {
                        Label("\(ByteCountFormatter.string(fromByteCount: Int64(model.downloadRate), countStyle: .binary))/s", systemImage: "arrow.down")
                        Text("Total \(ByteCountFormatter.string(fromByteCount: Int64(model.received), countStyle: .binary))")
                            .font(.caption2).foregroundStyle(muted)
                    }
                    Spacer(minLength: 4)
                    VStack(alignment: .leading, spacing: 4) {
                        Label("\(ByteCountFormatter.string(fromByteCount: Int64(model.uploadRate), countStyle: .binary))/s", systemImage: "arrow.up")
                        Text("Total \(ByteCountFormatter.string(fromByteCount: Int64(model.sent), countStyle: .binary))")
                            .font(.caption2).foregroundStyle(muted)
                    }
                }
                .font(.caption)
                .foregroundStyle(muted)
            }
        }
        .padding(16)
        .background(panel, in: RoundedRectangle(cornerRadius: 18))
    }

    private var locationsCard: some View {
        VStack(spacing: 0) {
            HStack {
                Text("Locations").font(.headline)
                Spacer()
                Button(action: model.pingLocations) {
                    Image(systemName: "speedometer")
                        .font(.system(size: 16, weight: .semibold))
                        .foregroundStyle(green)
                        .frame(width: 42, height: 40)
                        .contentShape(Rectangle())
                }
                .disabled(model.busy)
                .accessibilityLabel("Measure and sort locations by response time")
                Button {
                    Task { await model.refreshRegions() }
                } label: {
                    Image(systemName: "arrow.clockwise")
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundStyle(muted)
                        .frame(width: 42, height: 40)
                        .contentShape(Rectangle())
                }
                .disabled(model.busy)
                .accessibilityLabel("Refresh locations")
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 6)
            ScrollView {
                LazyVStack(spacing: 0) {
                    locationRow(code: "fastest", name: "Fastest", flag: "⚡", ping: nil, locked: false)
                    ForEach(model.regions) { region in
                        locationRow(code: region.code, name: region.name, flag: region.flag,
                                    ping: region.ping, locked: region.locked)
                    }
                }
            }
            .scrollIndicators(.hidden)
        }
        .background(panel, in: RoundedRectangle(cornerRadius: 18))
    }

    private func locationRow(code: String, name: String, flag: String, ping: UInt64?, locked: Bool) -> some View {
        let selected = model.selectedCountry == code
        return Button {
            model.selectedCountry = code
        } label: {
            HStack(spacing: 12) {
                Text(flag).font(.system(size: 22)).frame(width: 30)
                Text(name).font(.system(size: 15, weight: selected ? .semibold : .regular))
                    .foregroundStyle(.white).lineLimit(1)
                if locked {
                    Text("$").font(.system(size: 10, weight: .bold)).foregroundStyle(muted)
                }
                Spacer(minLength: 4)
                if let ping { Text("\(ping) ms").font(.caption.monospacedDigit()).foregroundStyle(green) }
                Image(systemName: selected ? "checkmark.circle.fill" : "circle")
                    .foregroundStyle(selected ? green : muted.opacity(0.6))
                    .font(.system(size: 17))
            }
            .padding(.horizontal, 14)
            .frame(minHeight: 52)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(model.connected || model.connecting || model.busy)
        .accessibilityLabel("\(name)\(locked ? ", paid location" : "")\(ping.map { ", \($0) milliseconds" } ?? "")\(selected ? ", selected" : "")")
    }

    private var accountCard: some View {
        HStack(spacing: 12) {
            Image(systemName: "person.crop.circle")
                .font(.system(size: 22)).foregroundStyle(muted)
            VStack(alignment: .leading, spacing: 3) {
                Text(model.account?.email ?? "Mozilla account")
                    .font(.subheadline.weight(.medium)).lineLimit(1)
                Text(model.account == nil ? "Sign in to connect" : "Signed in")
                    .font(.caption).foregroundStyle(muted)
            }
            Spacer(minLength: 8)
            if model.account == nil {
                Button("Sign in", action: model.signIn)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(green)
            } else {
                Button {
                    model.signOut()
                } label: {
                    Image(systemName: "rectangle.portrait.and.arrow.right")
                        .foregroundStyle(muted).frame(width: 40, height: 40)
                }
                .disabled(model.connected || model.connecting || model.busy)
                .accessibilityLabel("Sign out")
            }
        }
        .padding(14)
        .background(panel, in: RoundedRectangle(cornerRadius: 16))
    }

    private var routingCard: some View {
        DisclosureGroup(isExpanded: $routingExpanded) {
            VStack(alignment: .leading, spacing: 10) {
                Toggle("Kill Switch", isOn: $model.killSwitch)
                    .disabled(model.busy || model.connecting || model.connected)
                Text("Protects traffic while the tunnel starts or reconnects. Incompatible with direct routes.")
                    .font(.caption2).foregroundStyle(muted)
                HStack {
                    TextField(ruleAction == "tun direct" ? "192.0.2.0/24" : "example.org", text: $ruleTarget)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                        .textFieldStyle(.roundedBorder)
                    Picker("Action", selection: $ruleAction) {
                        ForEach(ruleActions.indices, id: \.self) { index in
                            Text(ruleActions[index].0).tag(ruleActions[index].1)
                        }
                    }
                    .pickerStyle(.menu)
                    Button("Add") {
                        if model.addRoutingRule(action: ruleAction, target: ruleTarget) {
                            ruleTarget = ""
                        }
                    }
                    .disabled(ruleTarget.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
                .disabled(model.busy || model.connecting)
                Text("Advanced rules · one per line")
                    .font(.caption).foregroundStyle(muted)
                TextEditor(text: $model.routingRules)
                    .font(.system(size: 13, design: .monospaced))
                    .foregroundStyle(.white)
                    .scrollContentBackground(.hidden)
                    .frame(height: 120)
                    .padding(8)
                    .background(background, in: RoundedRectangle(cornerRadius: 12))
                    .disabled(model.busy || model.connecting)
                Text("proxy direct example.com\ntun direct 192.0.2.0/24\nshield block ads.example.com")
                    .font(.caption2.monospaced())
                    .foregroundStyle(muted)
                    .textSelection(.enabled)
                HStack {
                    Spacer()
                    Button(action: model.saveRoutingRules) {
                        Label("Save", systemImage: "checkmark")
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(green)
                    }
                    .disabled(model.busy || model.connecting)
                }
            }
            .padding(.top, 10)
        } label: {
            Label("Routing rules", systemImage: "line.3.horizontal.decrease.circle")
                .font(.headline)
                .foregroundStyle(.white)
        }
        .tint(green)
        .padding(16)
        .background(panel, in: RoundedRectangle(cornerRadius: 18))
    }

    private var connectionLocation: String {
        guard model.connected else { return model.selectedCountry == "fastest"
            ? "Fastest available location" : model.regions.first(where: { $0.code == model.selectedCountry })?.name ?? "Selected location" }
        let flag = model.regions.first(where: { $0.code == model.activeCountryCode })?.flag ?? "🌐"
        return "\(flag)  \(model.activeCountry.isEmpty ? "Connected" : model.activeCountry)"
    }
}

private extension Color {
    init(red: Int, green: Int, blue: Int) {
        self.init(.sRGB, red: Double(red) / 255, green: Double(green) / 255,
                  blue: Double(blue) / 255, opacity: 1)
    }
}
