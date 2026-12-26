import SwiftUI

/// VESPER design system: charcoal overlay panels with purple controls.
/// Supports a persisted dark mode (default ON) and a light fallback.
enum AppTheme {
    static let darkModeKey = "vesper.darkMode"
    static var isDark: Bool {
        let defaults = UserDefaults.standard
        if defaults.object(forKey: darkModeKey) == nil { return true }
        return defaults.bool(forKey: darkModeKey)
    }

    static let accent = Color(red: 0.66, green: 0.28, blue: 0.94)
    static let accentDeep = Color(red: 0.31, green: 0.09, blue: 0.49)
    static let ink = Color(red: 0.05, green: 0.045, blue: 0.04)
    static var secondaryAccent: Color { isDark ? Color(red: 0.82, green: 0.65, blue: 1.0) : Color(red: 0.43, green: 0.22, blue: 0.63) }
    static var pageBackground: Color { isDark ? Color(red: 0.035, green: 0.035, blue: 0.043) : Color(red: 0.957, green: 0.947, blue: 0.929) }
    static var consoleBackground: Color { isDark ? Color(red: 0.055, green: 0.055, blue: 0.066) : Color(red: 0.985, green: 0.977, blue: 0.962) }
    static var referenceCard: Color { isDark ? Color(red: 0.086, green: 0.086, blue: 0.100) : Color(red: 1.0, green: 0.996, blue: 0.986) }
    static var cardElevated: Color { isDark ? Color(red: 0.125, green: 0.125, blue: 0.143) : Color(red: 0.943, green: 0.925, blue: 0.896) }
    static var rowBackground: Color { isDark ? Color(red: 0.065, green: 0.065, blue: 0.076) : Color(red: 0.955, green: 0.940, blue: 0.915) }
    static var toggleOff: Color { isDark ? Color(red: 0.19, green: 0.19, blue: 0.215) : Color(red: 0.80, green: 0.775, blue: 0.735) }
    static var border: Color { isDark ? Color.white.opacity(0.08) : Color.black.opacity(0.09) }
    static var borderStrong: Color { isDark ? Color.white.opacity(0.16) : Color.black.opacity(0.18) }
    static var muted: Color { isDark ? Color.white.opacity(0.52) : Color.black.opacity(0.55) }
    static var paper: Color { isDark ? Color(red: 0.965, green: 0.965, blue: 0.975) : Color(red: 0.09, green: 0.075, blue: 0.06) }
    static let danger = Color(red: 0.86, green: 0.36, blue: 0.33)
    static let success = Color(red: 0.45, green: 0.84, blue: 0.56)
    static let pageInset: CGFloat = 16
    static let rowIconSize: CGFloat = 17
    static let rowIconFrame: CGFloat = 28
    static let fileRowIconSize: CGFloat = 17
    static let fileRowIconFrame: CGFloat = 30
    static let fileRowHeight: CGFloat = 60
    static let appIconSize: CGFloat = 32
    static let emptyIconSize: CGFloat = 30
    static let selectionIconSize: CGFloat = 18
}

/// Lightweight static backdrop (no continuous timers or canvas loops).
struct VesperBackdrop: View {
    var body: some View {
        GeometryReader { proxy in
            ZStack {
                AppTheme.pageBackground
                Image("UltraEgoWallpaper")
                    .resizable()
                    .scaledToFill()
                    .frame(width: proxy.size.width, height: proxy.size.height)
                    .clipped()
                    .overlay(Color.black.opacity(AppTheme.isDark ? 0.48 : 0.66))
                    .overlay(Color(red: 0.22, green: 0.04, blue: 0.34).opacity(0.20))
                LinearGradient(
                    colors: [
                        Color.black.opacity(AppTheme.isDark ? 0.18 : 0.42),
                        Color(red: 0.20, green: 0.04, blue: 0.32).opacity(0.16),
                        AppTheme.pageBackground.opacity(AppTheme.isDark ? 0.58 : 0.82)
                    ],
                    startPoint: .topTrailing,
                    endPoint: .bottomLeading
                )
                RadialGradient(
                    colors: [AppTheme.accent.opacity(AppTheme.isDark ? 0.18 : 0.12), .clear],
                    center: .topTrailing,
                    startRadius: 10,
                    endRadius: 300
                )
            }
            .frame(width: proxy.size.width, height: proxy.size.height)
            .clipped()
        }
    }
}

/// Purple pill switch that matches the reference overlay panels.
struct VesperToggleStyle: ToggleStyle {
    func makeBody(configuration: Configuration) -> some View {
        ZStack(alignment: configuration.isOn ? .trailing : .leading) {
            Capsule(style: .continuous)
                .fill(configuration.isOn ? AppTheme.accent : AppTheme.toggleOff)
                .frame(width: 46, height: 26)
                .overlay(
                    Capsule(style: .continuous)
                        .stroke(
                            configuration.isOn ? AppTheme.secondaryAccent.opacity(0.65) : AppTheme.border,
                            lineWidth: 1
                        )
                )
            Circle()
                .fill(Color.white)
                .frame(width: 20, height: 20)
                .padding(3)
                .shadow(color: Color.black.opacity(0.30), radius: 2, x: 0, y: 1)
        }
        .contentShape(Capsule(style: .continuous))
        .onTapGesture {
            withAnimation(.spring(response: 0.30, dampingFraction: 0.80)) {
                configuration.isOn.toggle()
            }
        }
        .accessibilityAddTraits(configuration.isOn ? .isSelected : [])
    }
}

/// Small rounded icon tile used in panel headers.
struct VesperIconTile: View {
    let icon: String
    var size: CGFloat = 38

    var body: some View {
        Image(systemName: icon)
            .font(.system(size: size * 0.42, weight: .bold))
            .foregroundStyle(AppTheme.secondaryAccent)
            .frame(width: size, height: size)
            .background(
                LinearGradient(
                    colors: [AppTheme.accent.opacity(0.34), AppTheme.accentDeep.opacity(0.30)],
                    startPoint: .topLeading,
                    endPoint: .bottomTrailing
                ),
                in: RoundedRectangle(cornerRadius: size * 0.28, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: size * 0.28, style: .continuous)
                    .stroke(AppTheme.accent.opacity(0.35), lineWidth: 1)
            )
            .accessibilityHidden(true)
    }
}

struct VesperCardHeader: View {
    let icon: String
    let title: String
    let subtitle: String

    var body: some View {
        HStack(spacing: 12) {
            VesperIconTile(icon: icon)
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.system(size: 15, weight: .bold, design: .rounded))
                    .foregroundStyle(AppTheme.paper)
                    .lineLimit(1)
                    .minimumScaleFactor(0.78)
                if !subtitle.isEmpty {
                    Text(subtitle)
                        .font(.system(size: 12, weight: .medium, design: .rounded))
                        .foregroundStyle(AppTheme.muted)
                        .lineLimit(2)
                        .minimumScaleFactor(0.82)
                }
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 12)
    }
}

/// Rounded panel with an icon/title/subtitle header and a divider.
struct VesperCard<Content: View>: View {
    let icon: String
    let title: String
    let subtitle: String
    let content: Content

    init(icon: String, title: String, subtitle: String, @ViewBuilder content: () -> Content) {
        self.icon = icon
        self.title = title
        self.subtitle = subtitle
        self.content = content()
    }

    var body: some View {
        VStack(spacing: 0) {
            VesperCardHeader(icon: icon, title: title, subtitle: subtitle)
            Rectangle()
                .fill(AppTheme.border)
                .frame(height: 1)
            content
        }
        .background(AppTheme.referenceCard, in: RoundedRectangle(cornerRadius: 18, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 18, style: .continuous)
                .stroke(AppTheme.border, lineWidth: 1)
        )
    }
}

/// Large page title with a muted subtitle, as in the reference overlay.
struct VesperPageHeader: View {
    let title: String
    let subtitle: String

    var body: some View {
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
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 4)
        .padding(.top, 4)
    }
}

/// Standard list row used inside VesperCard.
struct VesperRow<Trailing: View>: View {
    let title: String
    var subtitle: String? = nil
    var isHighlighted: Bool = false
    let trailing: () -> Trailing

    init(
        title: String,
        subtitle: String? = nil,
        isHighlighted: Bool = false,
        @ViewBuilder trailing: @escaping () -> Trailing
    ) {
        self.title = title
        self.subtitle = subtitle
        self.isHighlighted = isHighlighted
        self.trailing = trailing
    }

    var body: some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 3) {
                Text(title)
                    .font(.system(size: 15, weight: .semibold, design: .rounded))
                    .foregroundStyle(AppTheme.paper)
                    .lineLimit(1)
                    .minimumScaleFactor(0.78)
                if let subtitle, !subtitle.isEmpty {
                    Text(subtitle)
                        .font(.system(size: 11, weight: .medium, design: .rounded))
                        .foregroundStyle(isHighlighted ? AppTheme.secondaryAccent : AppTheme.muted)
                        .lineLimit(2)
                        .minimumScaleFactor(0.82)
                }
            }
            Spacer(minLength: 8)
            trailing()
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 11)
        .background(isHighlighted ? AppTheme.cardElevated.opacity(0.72) : Color.clear)
        .overlay(alignment: .leading) {
            if isHighlighted {
                RoundedRectangle(cornerRadius: 2, style: .continuous)
                    .fill(AppTheme.accent)
                    .frame(width: 3)
                    .padding(.vertical, 9)
            }
        }
    }
}

/// Compact purple capsule switch used by rows that run an async action.
struct VesperSwitchGlyph: View {
    let isOn: Bool
    var isBusy: Bool = false

    var body: some View {
        ZStack(alignment: isOn ? .trailing : .leading) {
            Capsule(style: .continuous)
                .fill(isOn ? AppTheme.accent : AppTheme.toggleOff)
                .frame(width: 46, height: 26)
                .overlay(
                    Capsule(style: .continuous)
                        .stroke(isOn ? AppTheme.secondaryAccent.opacity(0.65) : AppTheme.border, lineWidth: 1)
                )
            if isBusy {
                ProgressView()
                    .scaleEffect(0.62)
                    .tint(.white)
                    .frame(width: 20, height: 20)
                    .padding(3)
            } else {
                Circle()
                    .fill(Color.white)
                    .frame(width: 20, height: 20)
                    .padding(3)
                    .shadow(color: Color.black.opacity(0.30), radius: 2, x: 0, y: 1)
            }
        }
        .animation(.spring(response: 0.30, dampingFraction: 0.80), value: isOn)
        .accessibilityHidden(true)
    }
}

struct AppRowIcon: View {
    let systemName: String
    var tint: Color = AppTheme.accent
    var symbolSize: CGFloat = AppTheme.rowIconSize
    var frameSize: CGFloat = AppTheme.rowIconFrame

    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: 7, style: .continuous)
                .fill(tint.opacity(0.14))
            Image(systemName: systemName)
                .font(.system(size: symbolSize, weight: .medium))
                .foregroundStyle(tint)
        }
        .frame(width: frameSize, height: frameSize)
        .accessibilityHidden(true)
    }
}

struct AppSearchField: View {
    @Binding var text: String
    let prompt: String
    let clearLabel: String

    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: "magnifyingglass")
                .font(.system(size: 14, weight: .medium))
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)

            TextField(prompt, text: $text)
                .font(.body)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .submitLabel(.search)

            if !text.isEmpty {
                Button {
                    text = ""
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .font(.system(size: 14, weight: .medium))
                        .foregroundStyle(.tertiary)
                }
                .buttonStyle(.plain)
                .accessibilityLabel(clearLabel)
            }
        }
        .padding(.horizontal, 11)
        .frame(minHeight: 36)
        .background(
            Color(uiColor: .secondarySystemFill),
            in: RoundedRectangle(cornerRadius: 10, style: .continuous)
        )
        .padding(.horizontal, AppTheme.pageInset)
        .padding(.vertical, 8)
        .background(.bar)
    }
}

struct AppLogo: View {
    var size: CGFloat = 44

    var body: some View {
        Group {
            if let icon = UIImage(named: "VesperLogo")
                ?? UIImage(named: "VesperEmblem")
                ?? UIImage(named: "AppIcon60x60")
                ?? Bundle.main.path(forResource: "AppIcon60x60@2x", ofType: "png").flatMap(UIImage.init(contentsOfFile:))
                ?? UIImage(named: "AppIcon") {
                Image(uiImage: icon)
                    .resizable()
                    .scaledToFill()
            } else {
                Image(systemName: "slider.horizontal.3")
                    .font(.title2.weight(.semibold))
                    .foregroundStyle(.white)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .background(AppTheme.pageBackground)
            }
        }
        .frame(width: size, height: size)
        .clipShape(RoundedRectangle(cornerRadius: size * 0.22, style: .continuous))
        .accessibilityHidden(true)
    }
}
