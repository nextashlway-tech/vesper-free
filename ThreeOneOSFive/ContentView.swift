import SwiftUI
import UIKit
import AVFoundation

struct ContentView: View {
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.appLanguage) private var appLanguage
    @EnvironmentObject private var appState: AppState
    @EnvironmentObject private var licenseManager: LicenseManager
    @State private var remoteSyncTask: Task<Void, Never>?
    @State private var fileSafety: [String: Bool] = [:]
    @StateObject private var patchStore = PatchProjectStore()
    @State private var patchOperationBusy = false
    @State private var injectingRemotePatchKey: String?
    @State private var restoringPatchKey: String?
    @State private var patchEnabled: [String: Bool] = [:]
    @State private var isAimActivationNoticeVisible = false
    @State private var aimActivationNoticeID = UUID()
    @State private var showVSPDisclaimer = false
    @AppStorage("vesper.vspDisclaimerSuppressed") private var vspDisclaimerSuppressed = false
    // Persisted (not @State) so the selected tab also survives iOS killing
    // the process while backgrounded — otherwise a relaunch always lands
    // back on tab 0 and looks like a full restart.
    @AppStorage("vesper.selectedAppTab") private var selectedAppTab = 0
    @State private var tabContentOpacity = 1.0
    @AppStorage("vesper.selectedPatchGame") private var selectedPatchGame = "normal"
    @AppStorage("vesper.vspEnabled") private var vspEnabled = false
    @AppStorage(AppTheme.darkModeKey) private var darkModeEnabled = true
    @AppStorage("vesper.selectedBodyWeaponsCategory") private var selectedBodyWeaponsCategory = "body"
    @AppStorage("keepPatchesActiveAfterExit") private var keepPatchesActiveAfterExit = true
    private let fileNames: [String] = []
    private let normalPatchFiles: [String] = []
    private let maxPatchFiles: [String] = []

    private var selectedPatchBundleID: String {
        selectedPatchGame == "max" ? "com.dts.freefiremax" : "com.dts.freefireth"
    }

    private var selectedCatalogMode: String {
        vspEnabled ? "vsp" : "basic"
    }

    private var selectedPatchGameTitle: String {
        appLanguage.text(selectedPatchGame == "max" ? "vesper.game.max_title" : "vesper.game.normal_title")
    }

    private var selectedPatchTargetTitle: String {
        appLanguage.text(selectedPatchGame == "max" ? "vesper.game.max_target" : "vesper.game.normal_target")
    }

    private var selectedAimPatchIsActive: Bool {
        let bundleID = selectedPatchBundleID
        let remoteIsActive = patchStore.remoteEntries(category: "aim", bundleID: bundleID, catalogMode: selectedCatalogMode)
            .contains { patchStore.isRemotePatchActive($0) }
        let localFiles = selectedPatchGame == "max" ? maxPatchFiles : normalPatchFiles
        let localIsActive = localFiles.contains {
            patchEnabled[patchStateKey($0, targetBundleID: bundleID), default: false]
        }
        return remoteIsActive || localIsActive
    }

    var body: some View {
        TabView(selection: $selectedAppTab) {
            appTab(title: appLanguage.text("vesper.tab.aim"), tabTitle: appLanguage.text("vesper.tab.aim"), icon: "scope") { aimTab }
                .tag(0)
            appTab(title: appLanguage.text("vesper.tab.hologram"), tabTitle: appLanguage.text("vesper.tab.hologram"), icon: "square.stack.3d.up") { bodyWeaponsTab }
                .tag(1)
            appTab(title: appLanguage.text("vesper.tab.skin_mod"), tabTitle: appLanguage.text("vesper.tab.skin_mod"), icon: "sparkles") { skinModTab }
                .tag(2)
            appTab(title: appLanguage.text("vesper.tab.profile"), tabTitle: appLanguage.text("vesper.tab.profile"), icon: "person.crop.circle") { moreTab }
                .tag(3)
        }
        .preferredColorScheme(darkModeEnabled ? .dark : .light)
        .environment(\.layoutDirection, appLanguage == .arabic ? .rightToLeft : .leftToRight)
        .tint(AppTheme.accent)
        .toolbarBackground(AppTheme.consoleBackground.opacity(0.96), for: .tabBar)
        .toolbarBackground(.visible, for: .tabBar)
        .toolbarColorScheme(darkModeEnabled ? .dark : .light, for: .tabBar)
        .overlay {
            if patchStore.isRemoteDisabled {
                RemotePauseView()
            }
        }
        .sheet(item: $patchStore.passwordRequest, onDismiss: patchStore.cancelUnlock) { _ in
            PatchUnlockPrompt(store: patchStore)
        }
        .alert(appLanguage.text("vesper.patch.vsp_disclaimer_title"), isPresented: $showVSPDisclaimer) {
            Button(appLanguage.text("vesper.patch.vsp_disclaimer_cancel"), role: .cancel) {}
            Button(appLanguage.text("vesper.patch.vsp_disclaimer_continue")) {
                enableVSPMode()
            }
            Button(appLanguage.text("vesper.patch.vsp_disclaimer_dont_show_again")) {
                vspDisclaimerSuppressed = true
                enableVSPMode()
            }
        } message: {
            Text(appLanguage.text("vesper.patch.vsp_disclaimer_message"))
        }
        .onAppear {
            syncPatchStates()
            patchStore.syncVesperDash(sessionToken: licenseManager.clientSessionToken(), catalogMode: selectedCatalogMode, showCompletionAlert: false)
            startRemoteStateChecks()
        }
        .onChange(of: patchStore.isBusy) { isBusy in
            if !isBusy { syncPatchStates() }
        }
        .onChange(of: selectedAppTab) { _ in
            tabContentOpacity = 0
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.02) {
                withAnimation(.easeOut(duration: 0.30)) {
                    tabContentOpacity = 1
                }
            }
        }
        .onChange(of: licenseManager.clientSessionRevision) { _ in
            patchStore.syncVesperDash(sessionToken: licenseManager.clientSessionToken(), catalogMode: selectedCatalogMode, showCompletionAlert: false)
        }
        .onChange(of: vspEnabled) { isEnabled in
            patchStore.syncVesperDash(
                sessionToken: licenseManager.clientSessionToken(),
                catalogMode: isEnabled ? "vsp" : "basic",
                showCompletionAlert: false
            )
        }
        .onDisappear {
            remoteSyncTask?.cancel()
            remoteSyncTask = nil
            // Do not restore patches here. When this option is enabled, the
            // package remains active until the user switches it OFF manually.
            if keepPatchesActiveAfterExit {
                log("patch: leaving app without automatic restore")
            }
        }
        .onChange(of: scenePhase) { phase in
            if phase == .background {
                patchStore.discardPreparedRemoteProjects()
                restoreActivePatches()
                return
            }
            guard phase == .active, !patchOperationBusy else { return }
            syncPatchStates()
            patchStore.syncVesperDash(sessionToken: licenseManager.clientSessionToken(), catalogMode: selectedCatalogMode, showCompletionAlert: false)
        }
    }

    private func startRemoteStateChecks() {
        guard remoteSyncTask == nil else { return }
        remoteSyncTask = Task { @MainActor in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(30))
                guard !Task.isCancelled else { return }
                guard scenePhase == .active, !patchOperationBusy else { continue }
                patchStore.syncVesperDash(sessionToken: licenseManager.clientSessionToken(), catalogMode: selectedCatalogMode, showCompletionAlert: false)
            }
        }
    }

    private struct RemotePauseView: View {
        var body: some View {
            ZStack {
                AppTheme.pageBackground.opacity(0.96).ignoresSafeArea()
                VStack(spacing: 18) {
                    Image(systemName: "pause.circle.fill")
                        .font(.system(size: 64))
                        .foregroundStyle(AppTheme.secondaryAccent)
                    Text("SERVICE PAUSED")
                        .font(.system(size: 26, weight: .black, design: .rounded))
                    Text("This IPA has been paused by the administrator. Try again later.")
                        .multilineTextAlignment(.center)
                        .foregroundStyle(.white.opacity(0.72))
                        .padding(.horizontal, 28)
                }
                .foregroundStyle(.white)
            }
            .allowsHitTesting(true)
        }
    }

    private func appTab<Content: View>(title: String, tabTitle: String, icon: String, @ViewBuilder content: () -> Content) -> some View {
        NavigationStack {
            ZStack {
                VesperBackdrop().ignoresSafeArea()
                ScrollView(showsIndicators: false) {
                    VStack(spacing: 16) {
                        content()
                    }
                    .padding(.horizontal, 16)
                    .padding(.top, 12)
                    .padding(.bottom, 28)
                }
            }
            .navigationTitle(Text(verbatim: title))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar(.hidden, for: .navigationBar)
        }
        .tabItem {
            Label {
                Text(verbatim: tabTitle)
            } icon: {
                Image(systemName: icon)
            }
        }
        .opacity(tabContentOpacity)
    }

    private var aimTab: some View {
        VStack(spacing: 16) {
            gameIntro(
                title: appLanguage.text("vesper.tab.aim"),
                subtitle: appLanguage.text("vesper.aim.subtitle"),
                icon: "scope",
                status: selectedAimPatchIsActive ? "ACTIVATED" : nil
            )
            if isAimActivationNoticeVisible {
                Label(appLanguage.text("vesper.aim.activated"), systemImage: "checkmark.circle.fill")
                    .font(.system(size: 11, weight: .black, design: .rounded))
                    .tracking(0.7)
                    .foregroundStyle(AppTheme.success)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 14)
                    .padding(.vertical, 11)
                    .background(AppTheme.success.opacity(0.12), in: Capsule())
                    .overlay(Capsule().stroke(AppTheme.success.opacity(0.42), lineWidth: 1))
                    .transition(.move(edge: .top).combined(with: .opacity))
            }
            patchGameSelector
            aimCatalogSelector
            patchOptions(
                files: selectedPatchGame == "max" ? maxPatchFiles : normalPatchFiles,
                category: "aim",
                sectionTitle: selectedPatchGameTitle,
                targetTitle: selectedPatchTargetTitle,
                targetBundleID: selectedPatchBundleID
            )
        }
        .animation(.spring(response: 0.36, dampingFraction: 0.82), value: vspEnabled)
    }

    private var aimCatalogSelector: some View {
        VesperCard(
            icon: "square.split.2x1.fill",
            title: appLanguage.text("vesper.patch.features_title"),
            subtitle: ""
        ) {
            HStack(spacing: 8) {
                catalogModeButton(
                    title: appLanguage.text("vesper.patch.basic_title"),
                    subtitle: "",
                    isVSP: false
                )
                catalogModeButton(
                    title: appLanguage.text("vesper.patch.vsp_title"),
                    subtitle: "",
                    isVSP: true
                )
            }
            .padding(6)
            .background(AppTheme.referenceCard, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
        }
    }

    private func catalogModeButton(title: String, subtitle: String, isVSP: Bool) -> some View {
        let isSelected = vspEnabled == isVSP
        return Button {
            if isVSP {
                if vspEnabled || vspDisclaimerSuppressed {
                    enableVSPMode()
                } else {
                    showVSPDisclaimer = true
                }
            } else {
                withAnimation(.spring(response: 0.36, dampingFraction: 0.78)) {
                    vspEnabled = false
                }
            }
        } label: {
            VStack(spacing: 5) {
                Text(title)
                    .font(.system(size: 10, weight: .black, design: .rounded))
                    .tracking(0.55)
                    .lineLimit(1)
                    .minimumScaleFactor(0.82)
                if !subtitle.isEmpty {
                    Text(subtitle)
                        .font(.system(size: 9, weight: .medium, design: .rounded))
                        .lineLimit(1)
                        .minimumScaleFactor(0.78)
                }
            }
            .foregroundStyle(isSelected ? AppTheme.paper : AppTheme.paper.opacity(0.58))
            .frame(maxWidth: .infinity, minHeight: 50)
            .background(isSelected ? AppTheme.accent.opacity(0.22) : Color.clear, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).stroke(isSelected ? AppTheme.accent.opacity(0.82) : Color.clear, lineWidth: 1))
            .scaleEffect(isSelected ? 1 : 0.98)
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(isSelected ? .isSelected : [])
    }

    private func enableVSPMode() {
        withAnimation(.spring(response: 0.36, dampingFraction: 0.78)) {
            vspEnabled = true
        }
    }

    private var bodyWeaponsTab: some View {
        VStack(spacing: 16) {
            gameIntro(
                title: appLanguage.text("vesper.tab.hologram"),
                subtitle: appLanguage.text("vesper.body.subtitle"),
                icon: "square.stack.3d.up"
            )
            patchGameSelector
            bodyWeaponsCategorySelector
            patchOptions(
                files: [],
                category: selectedBodyWeaponsCategory == "weapons" ? "weapons" : "body",
                sectionTitle: selectedPatchGameTitle,
                targetTitle: selectedPatchTargetTitle,
                targetBundleID: selectedPatchBundleID
            )
        }
    }

    private var bodyWeaponsCategorySelector: some View {
        HStack(spacing: 8) {
            bodyWeaponsCategoryButton(title: appLanguage.text("vesper.patch.category_body"), category: "body", icon: "person.fill")
            bodyWeaponsCategoryButton(title: appLanguage.text("vesper.patch.category_weapons"), category: "weapons", icon: "scope")
        }
        .padding(6)
        .background(AppTheme.referenceCard, in: RoundedRectangle(cornerRadius: 18, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 18, style: .continuous).stroke(AppTheme.secondaryAccent.opacity(0.24), lineWidth: 1))
    }

    private func bodyWeaponsCategoryButton(title: String, category: String, icon: String) -> some View {
        let isSelected = selectedBodyWeaponsCategory == category
        return Button {
            selectedBodyWeaponsCategory = category
        } label: {
            VStack(spacing: 4) {
                Label(title, systemImage: icon)
                    .font(.system(size: 10, weight: .black, design: .rounded))
                    .lineLimit(1)
                    .minimumScaleFactor(0.8)
                Text(appLanguage.text(isSelected ? "vesper.patch.selected" : "vesper.patch.type"))
                    .font(.system(size: 8, weight: .bold, design: .rounded))
                    .tracking(0.8)
            }
            .foregroundStyle(isSelected ? AppTheme.paper : AppTheme.paper.opacity(0.58))
            .frame(maxWidth: .infinity, minHeight: 48)
            .background(isSelected ? AppTheme.accent.opacity(0.20) : Color.clear, in: RoundedRectangle(cornerRadius: 13, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 13, style: .continuous).stroke(isSelected ? AppTheme.accent.opacity(0.78) : Color.clear, lineWidth: 1))
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(isSelected ? .isSelected : [])
    }

    private var skinModTab: some View {
        VStack(spacing: 16) {
            gameIntro(
                title: appLanguage.text("vesper.tab.skin_mod"),
                subtitle: appLanguage.text("vesper.skin.subtitle"),
                icon: "sparkles"
            )
            patchGameSelector
            patchOptions(files: [], category: "skin", sectionTitle: selectedPatchGameTitle, targetTitle: selectedPatchTargetTitle, targetBundleID: selectedPatchBundleID)
        }
    }

    private var patchGameSelector: some View {
        VesperCard(
            icon: "gamecontroller.fill",
            title: appLanguage.text("vesper.game.target"),
            subtitle: appLanguage.text(selectedPatchGame == "max" ? "vesper.game.max_selected" : "vesper.game.normal_selected")
        ) {
            Menu {
                Button {
                    selectPatchGame("normal")
                } label: {
                    Label(
                        appLanguage.text("vesper.game.normal_title"),
                        systemImage: selectedPatchGame == "normal" ? "checkmark.circle.fill" : "gamecontroller"
                    )
                }
                Button {
                    selectPatchGame("max")
                } label: {
                    Label(
                        appLanguage.text("vesper.game.max_title"),
                        systemImage: selectedPatchGame == "max" ? "checkmark.circle.fill" : "gamecontroller"
                    )
                }
            } label: {
                HStack(spacing: 10) {
                    Image(systemName: "gamecontroller.fill")
                    Text(appLanguage.text(selectedPatchGame == "max" ? "vesper.game.max_short" : "vesper.game.normal_short"))
                        .font(.system(size: 12, weight: .black, design: .rounded))
                        .tracking(0.5)
                    Spacer(minLength: 8)
                    Image(systemName: "chevron.down")
                        .font(.system(size: 11, weight: .black))
                }
                .foregroundStyle(AppTheme.paper)
                .padding(.horizontal, 14)
                .padding(.vertical, 13)
                .frame(maxWidth: .infinity)
                .background(AppTheme.accent.opacity(0.18), in: RoundedRectangle(cornerRadius: 13, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 13, style: .continuous)
                        .stroke(AppTheme.accent.opacity(0.52), lineWidth: 1)
                )
            }
            .buttonStyle(.plain)
            .accessibilityLabel(appLanguage.text("vesper.game.target"))
        }
    }

    private func selectPatchGame(_ game: String) {
        withAnimation(.spring(response: 0.30, dampingFraction: 0.82)) {
            selectedPatchGame = game
        }
    }

    private var moreTab: some View {
        SettingsView()
    }

    private var supportedDeviceTab: some View {
        VStack(spacing: 16) {
            gameIntro(title: "Compatibility", subtitle: "Device and iOS requirements.", icon: "iphone")
            devicePanel
            VesperCard(icon: "checkmark.seal.fill", title: "SUPPORTED IOS VERSIONS", subtitle: "Verified iOS builds") {
                VStack(alignment: .leading, spacing: 8) {
                    Text("iOS 17.0–17.7.x  •  iOS 18.0–18.7.1  •  iOS 26.0–26.6.1")
                        .font(.system(size: 13, weight: .semibold, design: .rounded))
                        .foregroundStyle(AppTheme.paper)
                        .fixedSize(horizontal: false, vertical: true)
                    Text("iOS 27.0 Developer Beta 1–4 and Public Beta 1–2")
                        .font(.system(size: 12, weight: .medium, design: .rounded))
                        .foregroundStyle(AppTheme.secondaryAccent)
                        .fixedSize(horizontal: false, vertical: true)
                    Text("Compatibility is checked using this device and its installed iOS version/build.")
                        .font(.system(size: 11, weight: .regular, design: .rounded))
                        .foregroundStyle(AppTheme.muted)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, 14)
                .padding(.vertical, 12)
            }
        }
    }

    private func gameIntro(title: String, subtitle: String, icon: String, status: String? = nil) -> some View {
        HStack(alignment: .top, spacing: 12) {
            VStack(alignment: .leading, spacing: 6) {
                Text(title)
                    .font(.system(size: 28, weight: .bold, design: .rounded))
                    .foregroundStyle(AppTheme.paper)
                    .lineLimit(1)
                    .minimumScaleFactor(0.72)
                Text(subtitle)
                    .font(.system(size: 13, weight: .medium, design: .rounded))
                    .foregroundStyle(AppTheme.muted)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 4)
            if let status {
                Label(status, systemImage: "checkmark.seal.fill")
                    .font(.system(size: 9, weight: .black, design: .rounded))
                    .tracking(0.5)
                    .foregroundStyle(AppTheme.success)
                    .padding(.horizontal, 9)
                    .padding(.vertical, 7)
                    .background(AppTheme.success.opacity(0.12), in: Capsule())
                    .overlay(Capsule().stroke(AppTheme.success.opacity(0.40), lineWidth: 1))
                    .lineLimit(1)
                    .minimumScaleFactor(0.8)
                    .padding(.top, 4)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 4)
        .padding(.top, 4)
    }

    private var devicePanel: some View {
        VesperCard(icon: "shield.lefthalf.filled", title: "CURRENT DEVICE STATUS", subtitle: "Device and support check") {
            VStack(spacing: 0) {
                statusRow(icon: "apple.logo", title: "iOS", value: AppInfo.osVersion, color: AppTheme.secondaryAccent)
                Rectangle().fill(AppTheme.border).frame(height: 1)
                statusRow(icon: "iphone", title: "Device", value: AppInfo.displayMachineName, color: AppTheme.secondaryAccent)
                Rectangle().fill(AppTheme.border).frame(height: 1)
                statusRow(icon: "checkmark.seal.fill", title: "Support", value: appState.isSupported ? "SUPPORTED" : "UNSUPPORTED", color: appState.isSupported ? AppTheme.success : AppTheme.danger)
                Text(appState.isSupported ? "This device and iOS build are within the verified support range." : "This device or iOS build is outside the verified support range.")
                    .font(.system(size: 11, weight: .medium, design: .rounded))
                    .foregroundStyle(AppTheme.muted)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 14)
                    .padding(.top, 2)
                    .padding(.bottom, 12)
            }
        }
    }

    private func patchOptions(
        files: [String],
        category: String,
        sectionTitle: String,
        targetTitle: String,
        targetBundleID: String
    ) -> some View {
        let categoryIcon = category == "skin" ? "sparkles" : (category == "esp" ? "eye.fill" : (category == "body" ? "person.fill" : (category == "weapons" ? "scope" : (category == "hologram" ? "cube.transparent" : "scope"))))
        let cardSubtitle: String
        switch category {
        case "aim": cardSubtitle = appLanguage.text("vesper.patch.aim_subtitle")
        case "skin": cardSubtitle = appLanguage.text("vesper.patch.skin_subtitle")
        case "body": cardSubtitle = appLanguage.text("vesper.patch.body_subtitle")
        case "weapons": cardSubtitle = appLanguage.text("vesper.patch.weapons_subtitle")
        default: cardSubtitle = appLanguage.text("vesper.patch.visual_subtitle")
        }
        let catalogMode = category == "aim" ? selectedCatalogMode : "basic"
        let remotePatches = patchStore.remoteEntries(category: category, bundleID: targetBundleID, catalogMode: catalogMode)
        return VesperCard(icon: categoryIcon, title: sectionTitle, subtitle: cardSubtitle) {
            VStack(spacing: 0) {
                if !remotePatches.isEmpty {
                    ForEach(Array(remotePatches.enumerated()), id: \.element.catalogIdentity) { index, remote in
                        let color = index.isMultiple(of: 2) ? AppTheme.accent : AppTheme.secondaryAccent
                        let remoteKey = patchStore.remotePatchKey(for: remote)
                        patchCard(
                            name: remote.name,
                            target: targetTitle,
                            package: remoteKey,
                            category: category,
                            color: color,
                            imageURL: VesperDashRemoteSync.validImageURL(for: remote),
                            statusText: remote.displayStatusText,
                            state: patchBinding(for: remoteKey, targetBundleID: targetBundleID),
                            targetBundleID: targetBundleID,
                            remote: remote
                        )
                        if index < remotePatches.count - 1 {
                            Rectangle()
                                .fill(AppTheme.border)
                                .frame(height: 1)
                                .padding(.horizontal, 14)
                        }
                    }
                } else {
                    emptyPatchState(category: category)
                }
            }
        }
    }

    @ViewBuilder
    private func emptyPatchState(category: String) -> some View {
        if patchStore.hasManifestSyncError {
            Label(appLanguage.text("vesper.patch.syncing"), systemImage: "arrow.triangle.2.circlepath")
                .font(.system(size: 11, weight: .bold, design: .rounded))
                .foregroundStyle(AppTheme.secondaryAccent)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, 14)
                .padding(.vertical, 14)
        } else if patchStore.isBusy {
            Label(appLanguage.text("vesper.patch.syncing"), systemImage: "arrow.down.circle")
                .font(.system(size: 11, weight: .bold, design: .rounded))
                .foregroundStyle(AppTheme.secondaryAccent)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, 14)
                .padding(.vertical, 14)
        } else if patchStore.hasCompletedInitialSync {
            if category == "aim" {
                EmptyView()
            } else {
                Text(appLanguage.text("vesper.patch.no_patches", category.uppercased()))
                    .font(.system(size: 11, weight: .bold, design: .rounded))
                    .foregroundStyle(AppTheme.muted)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 14)
                    .padding(.vertical, 14)
            }
        } else {
            Text(appLanguage.text("vesper.patch.waiting"))
                .font(.system(size: 11, weight: .bold, design: .rounded))
                .foregroundStyle(AppTheme.muted)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, 14)
                .padding(.vertical, 14)
        }
    }

    private func injectRemotePatch(_ remote: RemotePatch, targetBundleID: String) {
        guard !patchOperationBusy else { return }
        let remoteKey = patchStore.remotePatchKey(for: remote)
        patchOperationBusy = true
        injectingRemotePatchKey = remoteKey

        Task { @MainActor in
            do {
                try await patchStore.prepareRemoteProject(
                    for: remote,
                    sessionToken: licenseManager.clientSessionToken()
                )
                guard let project = patchStore.preparedRemoteProject(for: remote) else {
                    throw PatchPackageError.remoteImportFailed
                }
                patchStore.rememberRemoteProject(remote, projectID: project.id)
                _ = try await Task.detached(priority: .userInitiated) {
                    try DevicePatchService.apply(project: project)
                }.value

                patchStore.finishRemoteActivation(remote)
                setPatchState(for: remoteKey, targetBundleID: targetBundleID, enabled: true)
                syncPatchStates()
                if remote.normalizedCategory == "aim" {
                    presentAimActivationNotification()
                }
                PatchAudioFeedback.bypassActivated()
            } catch {
                patchStore.discardRemoteProjectMapping(for: remote)
                log("patch: remote inject failed for \(remote.name): \(error)")
            }
            injectingRemotePatchKey = nil
            patchOperationBusy = false
        }
    }

    private func patchCard(
        name: String,
        target: String,
        package: String,
        category: String,
        color: Color,
        imageURL: URL?,
        statusText: String,
        state: Binding<Bool>,
        targetBundleID: String,
        remote: RemotePatch? = nil
    ) -> some View {
        let stateKey = patchStateKey(package, targetBundleID: targetBundleID)
        return PatchOptionCard(
            name: name,
            target: target,
            color: color,
            imageURL: imageURL,
            statusText: statusText,
            isEnabled: state,
            isRestoring: restoringPatchKey == stateKey,
            isBusy: patchOperationBusy
        ) {
            if let remote,
               !patchStore.hasPreparedRemoteProject(for: remote),
               !patchStore.isRemotePatchActive(remote) {
                injectRemotePatch(remote, targetBundleID: targetBundleID)
            } else {
                togglePatch(
                    packageFilename: package,
                    state: state,
                    targetBundleID: targetBundleID,
                    category: category,
                    remote: remote
                )
            }
        }
    }

    private func patchBinding(for filename: String, targetBundleID: String) -> Binding<Bool> {
        let key = patchStateKey(filename, targetBundleID: targetBundleID)
        return Binding(
            get: { patchEnabled[key, default: false] },
            set: { patchEnabled[key] = $0 }
        )
    }

    private func patchStateKey(_ filename: String, targetBundleID: String) -> String {
        "\(targetBundleID)::\(filename)"
    }

    private func patchDisplayName(for filename: String) -> String {
        if filename == "OBB.3105" { return "AIMBODY" }
        if filename == "DRAG.3105" { return "AIM DRAG" }
        if filename == "MAGIC.3105" { return "AIM MAGIC" }
        if filename == "DRAGM.3105" { return "AIM DRAG" }
        if filename == "OBBM.3105" { return "AIMBODY" }
        if filename == "MAGICM.3105" { return "MAGIC BULLET" }
        if filename == "WEAPONS.3105" || filename == "WEAPONSM.3105" { return "WEAPONS HOLO" }
        return filename.replacingOccurrences(of: ".3105", with: "")
            .replacingOccurrences(of: " AIM ", with: " • ")
            .replacingOccurrences(of: "M", with: " M")
            .replacingOccurrences(of: "TH", with: " TH")
    }

    private func panelTitle(_ title: String, icon: String) -> some View {
        Label(title, systemImage: icon)
            .font(.system(size: 12, weight: .black, design: .rounded))
            .tracking(1.4)
            .foregroundStyle(AppTheme.accent)
    }

    private func statusRow(icon: String, title: String, value: String, color: Color) -> some View {
        HStack(spacing: 12) {
            Image(systemName: icon).font(.system(size: 15, weight: .bold)).foregroundStyle(color).frame(width: 22)
            Text(title).font(.system(size: 14, weight: .semibold, design: .rounded)).foregroundStyle(AppTheme.paper.opacity(0.78))
            Spacer()
            Text(value).font(.system(size: 13, weight: .bold, design: .rounded)).foregroundStyle(AppTheme.paper)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 11)
    }

    private func restoreActivePatches() {
        guard !keepPatchesActiveAfterExit else { return }
        var restoredReceipts = Set<UUID>()
        for item in patchStore.items {
            guard let bundleID = patchStore.remoteBundleID(for: item),
                  let receipt = DevicePatchService.latestReceipt(projectID: item.id, targetBundleID: bundleID),
                  restoredReceipts.insert(receipt.id).inserted else { continue }
            let filename = item.packageURL.lastPathComponent
            Task.detached(priority: .utility) {
                try? DevicePatchService.restore(receipt: receipt)
            }
            setPatchState(for: filename, targetBundleID: bundleID, enabled: false)
        }
        for remote in patchStore.remoteEntries {
            guard let projectID = patchStore.remoteProjectID(for: remote),
                  let receipt = DevicePatchService.latestReceipt(
                    projectID: projectID,
                    targetBundleID: remote.bundle_id
                  ),
                  restoredReceipts.insert(receipt.id).inserted else { continue }
            let remoteKey = patchStore.remotePatchKey(for: remote)
            Task.detached(priority: .utility) {
                do {
                    try DevicePatchService.restore(receipt: receipt)
                    await patchStore.finishRemoteRestore(remote)
                    await MainActor.run {
                        self.syncPatchStates()
                    }
                } catch {
                    log("patch: automatic remote restore failed: \(error.localizedDescription)")
                }
            }
            setPatchState(for: remoteKey, targetBundleID: remote.bundle_id, enabled: false)
        }
    }

    private func syncPatchStates() {
        // Keep the skin toggles in sync as well. Previously only the normal
        // patch list was refreshed, so every skin returned to OFF after a
        // relaunch/background transition even when its receipt was active.
        for filename in normalPatchFiles {
            patchEnabled[patchStateKey(filename, targetBundleID: "com.dts.freefireth")] = isPatchActive(filename, targetBundleID: "com.dts.freefireth")
        }
        for filename in maxPatchFiles {
            patchEnabled[patchStateKey(filename, targetBundleID: "com.dts.freefiremax")] = isPatchActive(filename, targetBundleID: "com.dts.freefiremax")
        }
        for item in patchStore.items {
            guard let bundleID = patchStore.remoteBundleID(for: item) else { continue }
            guard DevicePatchService.latestReceipt(projectID: item.id, targetBundleID: bundleID) != nil else {
                continue
            }
            let filename = item.packageURL.lastPathComponent
            patchEnabled[patchStateKey(filename, targetBundleID: bundleID)] = true
        }
        for remote in patchStore.remoteEntries {
            let key = patchStore.remotePatchKey(for: remote)
            patchEnabled[patchStateKey(key, targetBundleID: remote.bundle_id)] = patchStore.isRemotePatchActive(remote)
        }
    }

    private func isPatchActive(_ packageFilename: String, targetBundleID: String) -> Bool {
        patchItem(for: packageFilename, targetBundleID: targetBundleID)
            .flatMap { DevicePatchService.latestReceipt(projectID: $0.id, targetBundleID: targetBundleID) } != nil
    }

    private func patchItem(for packageFilename: String, targetBundleID: String = "com.dts.freefireth") -> PatchLibraryItem? {
        if let resolved = patchStore.localItem(for: packageFilename, targetBundleID: targetBundleID) {
            return resolved
        }
        let requestedName = (packageFilename as NSString).deletingPathExtension
        let wantsMax = targetBundleID == "com.dts.freefiremax"
        let requestedKey = requestedName.uppercased().hasSuffix("M")
            ? String(requestedName.dropLast()).uppercased()
            : requestedName.uppercased()
        return patchStore.items.first { item in
            let localFilename = item.packageURL.lastPathComponent
            if let data = try? PatchProjectLibrary.readPackage(at: item.packageURL) {
                let digest = VesperDashDigest.hex(data)
                if patchStore.remoteEntries.contains(where: {
                    $0.bundle_id == targetBundleID &&
                    digest.caseInsensitiveCompare($0.sha256) == .orderedSame
                }) {
                    return true
                }
            }
            if localFilename.caseInsensitiveCompare(packageFilename) == .orderedSame {
                if let remoteBundleID = patchStore.remoteBundleID(for: item) {
                    return remoteBundleID == targetBundleID
                }
                return item.project?.allBundleIdentifiers.contains(targetBundleID) == true
            }
            guard matchesTargetBundle(item, targetBundleID: targetBundleID) else { return false }
            let storedName = item.packageURL.deletingPathExtension().lastPathComponent
            let canonicalName = storedName
                .replacingOccurrences(of: "BundledPatch-", with: "", options: .caseInsensitive)
                .replacingOccurrences(of: "xTop1 External File (", with: "", options: .caseInsensitive)
                .trimmingCharacters(in: CharacterSet(charactersIn: ")"))
            let normalizedStoredName = (canonicalName as NSString).deletingPathExtension
            let storedKey = normalizedStoredName.uppercased()
            let aliasedStoredKey: String
            let gameSuffix = wantsMax ? "M" : ""
            if storedKey.hasPrefix("BODY") {
                aliasedStoredKey = "OBB" + gameSuffix
            } else if storedKey.hasPrefix("DRAG") {
                aliasedStoredKey = "DRAG" + gameSuffix
            } else if storedKey.hasPrefix("MAGIC") {
                aliasedStoredKey = "MAGIC" + gameSuffix
            } else if storedKey.hasPrefix("WEAPON") {
                aliasedStoredKey = "WEAPONS" + gameSuffix
            } else {
                aliasedStoredKey = storedKey
            }
            // The package filename is the authoritative UI-to-resource link.
            // This is required for descriptive project names such as
            // "3D WEAPONS" whose bundled resource is named WEAPONS.3105.
            if normalizedStoredName.caseInsensitiveCompare(requestedName) == .orderedSame {
                return true
            }
            if aliasedStoredKey == requestedName.uppercased() {
                return true
            }
            let projectTargets = item.project?.allBundleIdentifiers ?? []
            let hasRequestedBundle = projectTargets.contains(targetBundleID)
            let isCacheResource = item.project?.directories.contains {
                $0.relativePath.localizedCaseInsensitiveContains("cache_res")
            } == true || item.project?.rules.contains {
                $0.relativePath.localizedCaseInsensitiveContains("cache_res")
            } == true
            if requestedKey == "OBB", hasRequestedBundle, isCacheResource {
                return true
            }
            let projectName = item.project?.name.trimmingCharacters(in: .whitespacesAndNewlines).uppercased() ?? ""
            let storedIsMax = normalizedStoredName.uppercased().hasSuffix("M")
            let projectKey = projectName.hasSuffix("M") ? String(projectName.dropLast()) : projectName
            return projectKey == requestedKey && storedIsMax == wantsMax
        }
    }

    private func matchesTargetBundle(_ item: PatchLibraryItem, targetBundleID: String) -> Bool {
        if let remoteBundleID = patchStore.remoteBundleID(for: item) {
            return remoteBundleID == targetBundleID
        }
        return item.project?.allBundleIdentifiers.contains(targetBundleID) == true
    }

    private enum PatchActionResult {
        case applied
        case restored
        case unavailable(String)
    }

    private func setPatchState(for packageFilename: String, targetBundleID: String, enabled: Bool) {
        patchEnabled[patchStateKey(packageFilename, targetBundleID: targetBundleID)] = enabled
    }

    private func togglePatch(
        packageFilename: String,
        state: Binding<Bool>,
        targetBundleID: String = "com.dts.freefireth",
        category: String = "aim",
        remote: RemotePatch? = nil
    ) {
        guard !patchOperationBusy else { return }
        patchStore.refreshBundledPackages()
        let item = remote == nil ? patchItem(for: packageFilename, targetBundleID: targetBundleID) : nil
        let remoteProject = remote.flatMap { patchStore.preparedRemoteProject(for: $0) }
        let projectID = item?.id ?? remoteProject?.id ?? remote.flatMap { patchStore.remoteProjectID(for: $0) }
        let wasEnabled = state.wrappedValue

        guard let projectID else {
            return
        }
        if !wasEnabled, item == nil, remoteProject == nil {
            return
        }

        patchOperationBusy = true
        if wasEnabled {
            withAnimation(.spring(response: 0.42, dampingFraction: 0.76)) {
                restoringPatchKey = patchStateKey(packageFilename, targetBundleID: targetBundleID)
            }
        }
        let project = item?.project ?? remoteProject
        if !wasEnabled, let remote {
            patchStore.rememberRemoteProject(remote, projectID: projectID)
        }

        DispatchQueue.global(qos: .userInitiated).async {
            let result: PatchActionResult
            do {
                if wasEnabled {
                    guard let receipt = DevicePatchService.latestReceipt(
                        projectID: projectID,
                        targetBundleID: targetBundleID
                    ) else {
                        result = .unavailable("NO ACTIVE RECEIPT — NOTHING TO RESTORE")
                        DispatchQueue.main.async {
                            if let remote { self.patchStore.finishRemoteRestore(remote) }
                            self.syncPatchStates()
                            withAnimation(.easeOut(duration: 0.24)) {
                                self.setPatchState(for: packageFilename, targetBundleID: targetBundleID, enabled: false)
                                self.restoringPatchKey = nil
                            }
                            self.patchOperationBusy = false
                        }
                        return
                    }
                    try DevicePatchService.restore(receipt: receipt)
                    result = .restored
                } else {
                    guard let project else {
                        if let item, item.project == nil {
                            DispatchQueue.main.async {
                                self.patchStore.requestUnlock(for: item)
                                self.patchOperationBusy = false
                            }
                            return
                        }
                        result = .unavailable("PATCH DATA IS NO LONGER PREPARED — TAP INJECT")
                        DispatchQueue.main.async {
                            if let remote { self.patchStore.discardRemoteProjectMapping(for: remote) }
                            self.patchOperationBusy = false
                        }
                        return
                    }
                    log("patch: applying decoded project without persisting .3105 package=\(packageFilename) target=\(project.rules.first?.relativePath ?? "none")")
                    _ = try DevicePatchService.apply(project: project)
                    result = .applied
                }
            } catch let error as PatchPackageError {
                if case .missingTarget(let path) = error {
                    result = .unavailable("MISSING TARGET — \(path)")
                } else {
                    result = .unavailable("FAILED — \(error.localizedDescription)")
                }
            } catch {
                result = .unavailable("FAILED — \(error.localizedDescription)")
            }

            DispatchQueue.main.async {
                switch result {
                case .applied:
                    self.setPatchState(for: packageFilename, targetBundleID: targetBundleID, enabled: true)
                    if category == "aim" {
                        self.presentAimActivationNotification()
                    }
                    if let remote {
                        self.patchStore.finishRemoteActivation(remote)
                        self.syncPatchStates()
                    }
                    PatchAudioFeedback.bypassActivated()
                case .restored:
                    if let remote {
                        self.patchStore.finishRemoteRestore(remote)
                        self.syncPatchStates()
                    }
                    withAnimation(.spring(response: 0.48, dampingFraction: 0.74)) {
                        self.setPatchState(for: packageFilename, targetBundleID: targetBundleID, enabled: false)
                        self.restoringPatchKey = nil
                    }
                    PatchAudioFeedback.originalRestored()
                case .unavailable(let message):
                    if let remote, !wasEnabled { self.patchStore.discardRemoteProjectMapping(for: remote) }
                    log("patch: action unavailable: \(message)")
                    withAnimation(.easeOut(duration: 0.2)) {
                        self.restoringPatchKey = nil
                    }
                }
                self.patchOperationBusy = false
            }
        }
    }

    private func presentAimActivationNotification() {
        let noticeID = UUID()
        aimActivationNoticeID = noticeID
        withAnimation(.spring(response: 0.34, dampingFraction: 0.78)) {
            isAimActivationNoticeVisible = true
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 3) {
            guard aimActivationNoticeID == noticeID else { return }
            withAnimation(.easeOut(duration: 0.22)) {
                isAimActivationNoticeVisible = false
            }
        }
    }

    private func openGame(scheme: String) {
        guard let url = URL(string: "\(scheme)://") else { return }
        UIApplication.shared.open(url, options: [:]) { success in
            log("launch: \(scheme) success=\(success)")
        }
    }
}

private struct PatchOptionCard: View {
    let name: String
    let target: String
    let color: Color
    let imageURL: URL?
    let statusText: String
    @Binding var isEnabled: Bool
    let isRestoring: Bool
    let isBusy: Bool
    let action: () -> Void

    var body: some View {
        HStack(spacing: 12) {
            if let imageURL {
                AsyncImage(url: imageURL) { phase in
                    if let image = phase.image {
                        image.resizable().scaledToFill()
                    } else if phase.error != nil {
                        Image(systemName: "photo").foregroundStyle(color)
                    } else {
                        ProgressView().tint(color)
                    }
                }
                .frame(width: 44, height: 44)
                .background(AppTheme.rowBackground)
                .clipShape(RoundedRectangle(cornerRadius: 11, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 11, style: .continuous).stroke(AppTheme.border, lineWidth: 1))
            }

            VStack(alignment: .leading, spacing: 3) {
                Text(name)
                    .font(.system(size: 15, weight: .semibold, design: .rounded))
                    .foregroundStyle(AppTheme.paper)
                    .lineLimit(1)
                    .truncationMode(.tail)
                Text(isEnabled ? "INJECTED" : target)
                    .font(.system(size: 11, weight: .medium, design: .rounded))
                    .foregroundStyle(isEnabled ? AppTheme.secondaryAccent : AppTheme.muted)
                    .lineLimit(1)
                if !statusText.isEmpty {
                    Text(statusText)
                        .font(.system(size: 10, weight: .medium, design: .rounded))
                        .foregroundStyle(AppTheme.secondaryAccent.opacity(0.82))
                        .lineLimit(2)
                }
            }

            Spacer(minLength: 8)

            if isRestoring {
                Text("RESTORING…")
                    .font(.system(size: 9, weight: .black, design: .rounded))
                    .foregroundStyle(AppTheme.secondaryAccent)
                    .lineLimit(1)
            }

            Button(action: action) {
                VesperSwitchGlyph(isOn: isEnabled, isBusy: isBusy && isRestoring)
            }
            .buttonStyle(.plain)
            .disabled(isBusy)
            .accessibilityLabel(isEnabled ? "Turn off" : "Inject")
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 11)
        .background(isEnabled ? AppTheme.cardElevated.opacity(0.72) : Color.clear)
        .overlay(alignment: .leading) {
            if isEnabled {
                RoundedRectangle(cornerRadius: 2, style: .continuous)
                    .fill(AppTheme.accent)
                    .frame(width: 3)
                    .padding(.vertical, 9)
            }
        }
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
        .accessibilityLabel(statusText.isEmpty ? "\(name), \(target), \(isEnabled ? "Injected" : "Not injected")" : "\(name), \(target), \(statusText), \(isEnabled ? "Injected" : "Not injected")")
    }
}

enum EmbeddedAppResources {
    private static let payloadMagic = Array("VSPRPAY1".utf8)
    private static let footerMagic = Array("VSPRFTR1".utf8)
    private static let footerSize = 24
    private static let resources = loadResources()

    static func data(named name: String) -> Data? {
        resources[name]
    }

    private static func readUInt64(_ bytes: [UInt8], at offset: Int) -> UInt64? {
        guard offset >= 0, offset + 8 <= bytes.count else { return nil }
        var value: UInt64 = 0
        for byte in bytes[offset..<(offset + 8)] {
            value = (value << 8) | UInt64(byte)
        }
        return value
    }

    private static func loadResources() -> [String: Data] {
        guard let executableURL = Bundle.main.executableURL,
              let handle = try? FileHandle(forReadingFrom: executableURL) else { return [:] }
        defer { try? handle.close() }

        do {
            let fileSize = try handle.seekToEnd()
            guard let (payloadOffset, payloadSize) = try findPayload(handle: handle, fileSize: fileSize),
                  payloadSize <= 16_000_000 else { return [:] }
            try handle.seek(toOffset: payloadOffset)
            guard let payloadData = try handle.read(upToCount: Int(payloadSize)),
                  payloadData.count == Int(payloadSize) else { return [:] }
            let bytes = [UInt8](payloadData)
            guard Array(bytes.prefix(payloadMagic.count)) == payloadMagic,
                  bytes.count >= payloadMagic.count + 4 else { return [:] }

            var cursor = payloadMagic.count
            guard let recordCount = readUInt32(bytes, at: cursor) else { return [:] }
            cursor += 4
            guard recordCount == 7 else { return [:] }
            var result: [String: Data] = [:]

            for _ in 0..<recordCount {
                guard let nameSize = readUInt16(bytes, at: cursor),
                      let contentSize = readUInt64(bytes, at: cursor + 2) else { return [:] }
                cursor += 10
                guard nameSize > 0, contentSize <= UInt64(bytes.count),
                      cursor + Int(nameSize) <= bytes.count else { return [:] }
                let nameEnd = cursor + Int(nameSize)
                guard let name = String(bytes: bytes[cursor..<nameEnd], encoding: .utf8) else { return [:] }
                let contentStart = nameEnd
                let contentEnd = contentStart + Int(contentSize)
                guard contentEnd <= bytes.count else { return [:] }
                result[name] = Data(bytes[contentStart..<contentEnd])
                cursor = contentEnd
            }
            guard cursor == bytes.count,
                  Set(result.keys) == Set(["ACTIVADA.m4a", "DESACTIVADA.m4a", "Assets.car", "PkgInfo", "Info.plist", "AppIcon60x60@2x.png", "AppIcon76x76@2x~ipad.png"]) else { return [:] }
            return result
        } catch {
            log("audio: could not read embedded resources: \(error)")
            return [:]
        }
    }

    private static func findPayload(handle: FileHandle, fileSize: UInt64) throws -> (UInt64, UInt64)? {
        let blockSize: UInt64 = 1_048_576
        // The build appends up to 400 MiB of zero padding BEFORE the payload,
        // so the footer is always in the last ~17 MiB of the file. Scanning
        // the whole executable byte-by-byte on every launch could exceed
        // the watchdog on slower devices (a launch crash that looks random
        // across models). Restrict the scan to a tail window; if the footer
        // is not there, fall back to the full backward scan.
        let tailWindow: UInt64 = 17_000_000
        let scanFloor: UInt64 = fileSize > tailWindow ? fileSize - tailWindow : 0
        var scanEnd = fileSize
        while scanEnd > 0 {
            let scanStart = scanEnd > blockSize ? scanEnd - blockSize : 0
            try handle.seek(toOffset: scanStart)
            let blockData = try handle.read(upToCount: Int(scanEnd - scanStart)) ?? Data()
            let block = [UInt8](blockData)
            if block.count >= footerSize {
                for position in stride(from: block.count - footerSize, through: 0, by: -1) {
                    guard Array(block[position..<(position + footerMagic.count)]) == footerMagic,
                          let payloadOffset = readUInt64(block, at: position + footerMagic.count),
                          let payloadSize = readUInt64(block, at: position + footerMagic.count + 8),
                          payloadSize > 0,
                          payloadOffset + payloadSize == scanStart + UInt64(position) else { continue }
                    return (payloadOffset, payloadSize)
                }
            }
            if scanStart == 0 { break }
            if scanStart <= scanFloor {
                // Fast path exhausted the tail window without finding the
                // footer: continue with the legacy full-file scan.
                if scanFloor == 0 { break }
                scanEnd = scanStart + UInt64(footerSize - 1)
                continue
            }
            scanEnd = scanStart + UInt64(footerSize - 1)
        }
        return nil
    }

    private static func readUInt16(_ bytes: [UInt8], at offset: Int) -> Int? {
        guard offset >= 0, offset + 2 <= bytes.count else { return nil }
        return (Int(bytes[offset]) << 8) | Int(bytes[offset + 1])
    }

    private static func readUInt32(_ bytes: [UInt8], at offset: Int) -> Int? {
        guard offset >= 0, offset + 4 <= bytes.count else { return nil }
        return (Int(bytes[offset]) << 24) | (Int(bytes[offset + 1]) << 16)
            | (Int(bytes[offset + 2]) << 8) | Int(bytes[offset + 3])
    }
}

private enum PatchAudioFeedback {
    private static var player: AVAudioPlayer?

    static func bypassActivated() { play(resource: "ACTIVADA", ext: "m4a") }
    static func originalRestored() { play(resource: "DESACTIVADA", ext: "m4a") }

    private static func play(resource: String, ext: String) {
        let resourceName = "\(resource).\(ext)"
        guard let audioData = EmbeddedAppResources.data(named: resourceName) else {
            log("audio: missing embedded resource \(resourceName)")
            return
        }
        do {
            let session = AVAudioSession.sharedInstance()
            try session.setCategory(.ambient, mode: .default, options: [.mixWithOthers])
            try session.setActive(true, options: [])
            player = try AVAudioPlayer(data: audioData)
            player?.prepareToPlay()
            player?.play()
        } catch {
            log("audio: failed to play \(resource): \(error)")
        }
    }
}
private struct PatchUnlockPrompt: View {
    @Environment(\.dismiss) private var dismiss
    @ObservedObject var store: PatchProjectStore
    @State private var password = ""

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    SecureField("Package password", text: $password)
                        .textContentType(.password)
                        .submitLabel(.done)
                        .onSubmit(unlock)
                        .onChange(of: password) { _ in store.clearUnlockError() }
                    if let errorKey = store.unlockErrorKey {
                        Text(AppLanguage.english.text(errorKey))
                            .font(.footnote)
                            .foregroundStyle(.red)
                    }
                } footer: {
                    Text("Enter the password once to unlock this 3105 package on this device.")
                }
            }
            .navigationTitle("Unlock package")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Unlock", action: unlock)
                        .disabled(password.isEmpty || store.isBusy)
                }
            }
        }
    }

    private func unlock() {
        guard !password.isEmpty else { return }
        store.unlock(password: password)
    }
}
