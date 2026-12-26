import SwiftUI

/// Account page: Profile, Key time, Language, Log out.
struct SettingsView: View {
    @Environment(\.appLanguage) private var language
    @EnvironmentObject private var licenseManager: LicenseManager
    @AppStorage(AppLanguage.storageKey) private var languageCode = AppLanguage.english.rawValue
    @State private var isKeyVisible = false

    var body: some View {
        VStack(spacing: 16) {
            VesperPageHeader(
                title: language.text("vesper.profile.title"),
                subtitle: language.text("vesper.profile.subtitle")
            )
            profileCard
            keyTimeCard
            languageCard
            signOutCard
        }
        .onDisappear { isKeyVisible = false }
    }

    // MARK: - Profile

    private var profileCard: some View {
        VesperCard(
            icon: "person.crop.circle.fill",
            title: language.text("vesper.tab.profile"),
            subtitle: "ULTRA EGO VSP account"
        ) {
            VStack(spacing: 0) {
                HStack(spacing: 12) {
                    Image("VesperLogo")
                        .resizable()
                        .scaledToFill()
                        .frame(width: 52, height: 52)
                        .clipShape(RoundedRectangle(cornerRadius: 15, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: 15, style: .continuous)
                                .stroke(AppTheme.accent.opacity(0.55), lineWidth: 1)
                        )
                    VStack(alignment: .leading, spacing: 3) {
                        Text("ULTRA EGO VSP")
                            .font(.system(size: 17, weight: .bold, design: .rounded))
                            .tracking(0.5)
                            .foregroundStyle(AppTheme.paper)
                        HStack(spacing: 6) {
                            Circle()
                                .fill(licenseManager.isActive ? AppTheme.success : AppTheme.danger)
                                .frame(width: 7, height: 7)
                            Text(licenseManager.isActive ? "LICENSED" : "NOT ACTIVE")
                                .font(.system(size: 10, weight: .bold, design: .rounded))
                                .tracking(1)
                                .foregroundStyle(licenseManager.isActive ? AppTheme.success : AppTheme.danger)
                        }
                    }
                    Spacer(minLength: 0)
                    Image(systemName: "checkmark.seal.fill")
                        .font(.system(size: 18, weight: .bold))
                        .foregroundStyle(AppTheme.accent.opacity(0.9))
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 12)

                Rectangle()
                    .fill(AppTheme.border)
                    .frame(height: 1)

                HStack(spacing: 10) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(language.text("vesper.profile.access_key"))
                            .font(.system(size: 10, weight: .bold, design: .rounded))
                            .tracking(1)
                            .foregroundStyle(AppTheme.muted)
                        Text(displayedKey)
                            .font(.system(size: 12, weight: .semibold, design: .monospaced))
                            .foregroundStyle(AppTheme.paper)
                            .lineLimit(1)
                            .minimumScaleFactor(0.55)
                    }
                    Spacer(minLength: 4)
                    Button {
                        isKeyVisible.toggle()
                    } label: {
                        Image(systemName: isKeyVisible ? "eye.slash.fill" : "eye.fill")
                            .font(.system(size: 13, weight: .bold))
                            .foregroundStyle(AppTheme.secondaryAccent)
                            .frame(width: 36, height: 36)
                            .background(AppTheme.rowBackground, in: Circle())
                            .overlay(Circle().stroke(AppTheme.border, lineWidth: 1))
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(language.text(isKeyVisible ? "vesper.profile.hide_key" : "vesper.profile.show_key"))
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 11)
            }
        }
    }

    private var displayedKey: String {
        let key = licenseManager.rememberedKey() ?? ""
        if key.isEmpty { return language.text("vesper.profile.key_not_found") }
        if isKeyVisible { return key }
        return String(repeating: "•", count: max(10, min(key.count, 24)))
    }

    // MARK: - Key time

    private var keyTimeCard: some View {
        VesperCard(
            icon: "clock.badge.checkmark.fill",
            title: language.text("vesper.profile.license_time_left"),
            subtitle: language.text("vesper.profile.license_subtitle")
        ) {
            VStack(alignment: .leading, spacing: 6) {
                if let expiry = licenseManager.expirationDate {
                    TimelineView(.periodic(from: Date(), by: 1)) { timeline in
                        Text(timeRemaining(until: expiry, now: timeline.date))
                            .font(.system(size: 21, weight: .bold, design: .rounded))
                            .monospacedDigit()
                            .foregroundStyle(AppTheme.secondaryAccent)
                            .lineLimit(1)
                            .minimumScaleFactor(0.6)
                    }
                    Text(language.text("vesper.profile.expires", expiry.formatted(date: .abbreviated, time: .shortened)))
                        .font(.system(size: 11, weight: .medium, design: .rounded))
                        .foregroundStyle(AppTheme.muted)
                } else if licenseManager.hasExpiryInformation && licenseManager.expiryDateWasProvided {
                    Text(language.text("vesper.profile.expiry_unreadable"))
                        .font(.system(size: 13, weight: .semibold, design: .rounded))
                        .foregroundStyle(AppTheme.paper)
                } else if licenseManager.hasExpiryInformation {
                    Text(language.text("vesper.profile.no_expiry"))
                        .font(.system(size: 16, weight: .bold, design: .rounded))
                        .foregroundStyle(AppTheme.paper)
                } else {
                    Text(language.text(licenseManager.isBusy ? "vesper.profile.checking" : "vesper.profile.expiry_unavailable"))
                        .font(.system(size: 13, weight: .semibold, design: .rounded))
                        .foregroundStyle(AppTheme.paper.opacity(0.8))
                }

                if let lastCheck = licenseManager.lastCheckAttemptAt {
                    Text(language.text("vesper.profile.last_check", lastCheck.formatted(date: .abbreviated, time: .standard)))
                        .font(.system(size: 10, weight: .medium, design: .rounded))
                        .foregroundStyle(AppTheme.muted)
                } else {
                    Text(language.text("vesper.profile.silent_check"))
                        .font(.system(size: 10, weight: .medium, design: .rounded))
                        .foregroundStyle(AppTheme.muted)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 14)
            .padding(.vertical, 12)
        }
    }

    private func timeRemaining(until expiry: Date, now: Date) -> String {
        let seconds = Int(expiry.timeIntervalSince(now))
        guard seconds > 0 else { return "EXPIRED" }
        let days = seconds / 86_400
        let hours = (seconds % 86_400) / 3_600
        let minutes = (seconds % 3_600) / 60
        let remainingSeconds = seconds % 60
        if days > 0 { return language.text("vesper.time.days", days, hours, minutes, remainingSeconds) }
        if hours > 0 { return language.text("vesper.time.hours", hours, minutes, remainingSeconds) }
        if minutes > 0 { return language.text("vesper.time.minutes", minutes, remainingSeconds) }
        return language.text("vesper.time.seconds", remainingSeconds)
    }

    // MARK: - Language

    private var languageCard: some View {
        VesperCard(
            icon: "globe",
            title: language.text("vesper.profile.language"),
            subtitle: language.text("vesper.profile.choose_language")
        ) {
            VStack(spacing: 0) {
                ForEach(AppLanguage.allCases) { option in
                    let selected = languageCode == option.rawValue
                    Button {
                        withAnimation(.easeOut(duration: 0.20)) {
                            languageCode = option.rawValue
                        }
                    } label: {
                        HStack(spacing: 12) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(option.displayName)
                                    .font(.system(size: 15, weight: .semibold, design: .rounded))
                                    .foregroundStyle(AppTheme.paper)
                                Text(option.rawValue.uppercased())
                                    .font(.system(size: 10, weight: .bold, design: .rounded))
                                    .tracking(1)
                                    .foregroundStyle(AppTheme.muted)
                            }
                            Spacer(minLength: 8)
                            ZStack {
                                Circle()
                                    .stroke(selected ? AppTheme.accent : AppTheme.borderStrong, lineWidth: 1.5)
                                    .frame(width: 22, height: 22)
                                if selected {
                                    Circle()
                                        .fill(AppTheme.accent)
                                        .frame(width: 12, height: 12)
                                }
                            }
                        }
                        .padding(.horizontal, 14)
                        .padding(.vertical, 11)
                        .background(selected ? AppTheme.cardElevated.opacity(0.72) : Color.clear)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .accessibilityAddTraits(selected ? .isSelected : [])

                    if option.id != AppLanguage.allCases.last?.id {
                        Rectangle()
                            .fill(AppTheme.border)
                            .frame(height: 1)
                            .padding(.horizontal, 14)
                    }
                }
            }
        }
    }

    // MARK: - Log out

    private var signOutCard: some View {
        Button {
            isKeyVisible = false
            licenseManager.deactivate()
        } label: {
            HStack(spacing: 12) {
                Image(systemName: "rectangle.portrait.and.arrow.right")
                    .font(.system(size: 16, weight: .bold))
                    .foregroundStyle(AppTheme.danger)
                    .frame(width: 38, height: 38)
                    .background(AppTheme.danger.opacity(0.12), in: RoundedRectangle(cornerRadius: 11, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 11, style: .continuous)
                            .stroke(AppTheme.danger.opacity(0.28), lineWidth: 1)
                    )
                VStack(alignment: .leading, spacing: 2) {
                    Text(language.text("vesper.profile.sign_out"))
                        .font(.system(size: 15, weight: .bold, design: .rounded))
                        .foregroundStyle(AppTheme.paper)
                    Text(language.text("vesper.profile.sign_out_description"))
                        .font(.system(size: 11, weight: .medium, design: .rounded))
                        .foregroundStyle(AppTheme.muted)
                        .lineLimit(1)
                        .minimumScaleFactor(0.8)
                }
                Spacer(minLength: 0)
                Image(systemName: "chevron.right")
                    .font(.system(size: 12, weight: .bold))
                    .foregroundStyle(AppTheme.muted)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 12)
            .background(AppTheme.referenceCard, in: RoundedRectangle(cornerRadius: 18, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 18, style: .continuous)
                    .stroke(AppTheme.border, lineWidth: 1)
            )
        }
        .buttonStyle(.plain)
        .accessibilityHint("Removes the saved key from this device and returns to Enter Key")
    }
}
