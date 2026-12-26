import SwiftUI
import UIKit

/// Clean ULTRA EGO VSP login: a three-second mascot intro followed by the license form.
struct LicenseActivationView: View {
    @ObservedObject var manager: LicenseManager
    @State private var key = ""
    @State private var entered = false
    @State private var glow = false
    @State private var showLoginForm = false
    @State private var introStarted = false
    @State private var shake: CGFloat = 0
    @FocusState private var keyFocused: Bool

    private let violet = Color(red: 0.62, green: 0.38, blue: 1.0)
    private let violetBright = Color(red: 0.82, green: 0.64, blue: 1.0)
    private let violetDeep = Color(red: 0.34, green: 0.15, blue: 0.60)

    var body: some View {
        ZStack {
            UltraEgoLoginBackground()

            if showLoginForm {
                GeometryReader { geo in
                    ScrollView(showsIndicators: false) {
                        VStack(spacing: 0) {
                            emblem
                                .padding(.top, 28)

                            Text("ULTRA EGO VSP")
                                .font(.system(size: 17, weight: .black, design: .rounded))
                                .tracking(5.5)
                                .foregroundStyle(
                                    LinearGradient(
                                        colors: [violetBright, violet],
                                        startPoint: .leading,
                                        endPoint: .trailing
                                    )
                                )
                                .shadow(color: violet.opacity(0.85), radius: 12)
                                .padding(.top, 2)

                            form
                                .padding(.horizontal, 22)
                                .padding(.top, 20)

                            footer
                                .padding(.top, 16)

                            Color.clear.frame(height: 30)
                        }
                        .frame(maxWidth: .infinity, minHeight: geo.size.height, alignment: .top)
                        .opacity(entered ? 1 : 0)
                        .scaleEffect(entered ? 1 : 0.94)
                        .offset(y: entered ? 0 : 24)
                    }
                    .scrollDismissesKeyboard(.interactively)
                }
                .transition(.opacity.combined(with: .scale(scale: 0.96)))
            } else {
                introSplash
                    .transition(.opacity)
            }
        }
        .onAppear {
            guard !introStarted else { return }
            introStarted = true
            if key.isEmpty, let savedKey = manager.rememberedKey() {
                key = savedKey
            }
            withAnimation(.easeInOut(duration: 3.0)) {
                glow = true
            }
            DispatchQueue.main.asyncAfter(deadline: .now() + 3.0) {
                guard !manager.isActive else { return }
                withAnimation(.spring(response: 0.72, dampingFraction: 0.82)) {
                    showLoginForm = true
                    entered = true
                }
            }
        }
        .onChange(of: manager.message) { _ in
            guard manager.message != nil, !manager.isBusy, !manager.isActive else { return }
            withAnimation(.linear(duration: 0.38)) {
                shake += 1
            }
        }
        .onChange(of: manager.isActive) { active in
            guard active else { return }
            UINotificationFeedbackGenerator().notificationOccurred(.success)
        }
        .preferredColorScheme(.dark)
    }

    private var introSplash: some View {
        VStack(spacing: 18) {
            Image("UltraEgoLoginMark")
                .resizable()
                .scaledToFit()
                .frame(width: 152, height: 152)
                .shadow(color: violet.opacity(0.82), radius: 18)
                .shadow(color: violetBright.opacity(0.36), radius: 42)
                .scaleEffect(glow ? 1.08 : 0.72)
                .rotation3DEffect(
                    .degrees(glow ? 0 : -18),
                    axis: (x: 0.18, y: 1, z: 0),
                    perspective: 0.78
                )
                .animation(.easeInOut(duration: 3.0), value: glow)

            Text("ULTRA EGO VSP")
                .font(.system(size: 13, weight: .black, design: .rounded))
                .tracking(4.2)
                .foregroundStyle(violetBright.opacity(0.9))
                .opacity(glow ? 1 : 0.25)
                .animation(.easeInOut(duration: 2.2), value: glow)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .accessibilityHidden(true)
    }

    // MARK: - Emblem

    private var emblem: some View {
        Image("UltraEgoLoginMark")
            .resizable()
            .scaledToFit()
            .frame(width: 92, height: 92)
            .shadow(color: violet.opacity(0.70), radius: 14)
            .shadow(color: violetBright.opacity(0.28), radius: 30)
            .scaleEffect(entered ? 1 : 0.88)
            .animation(.spring(response: 0.60, dampingFraction: 0.82), value: entered)
            .frame(height: 122)
        .accessibilityHidden(true)
    }

    // MARK: - Form

    private var form: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Enter your key")
                .font(.system(size: 13, weight: .bold, design: .rounded))
                .foregroundStyle(.white.opacity(0.94))

            HStack(spacing: 12) {
                ZStack {
                    RoundedRectangle(cornerRadius: 9, style: .continuous)
                        .fill(
                            LinearGradient(
                                colors: [violet, violetDeep],
                                startPoint: .topLeading,
                                endPoint: .bottomTrailing
                            )
                        )
                        .frame(width: 30, height: 30)
                        .shadow(color: violet.opacity(0.7), radius: 6)
                    Image(systemName: "key.fill")
                        .font(.system(size: 13, weight: .bold))
                        .foregroundStyle(.white)
                }

                TextField("LICENSE-XXXX-XXXX", text: $key)
                    .focused($keyFocused)
                    .textInputAutocapitalization(.characters)
                    .autocorrectionDisabled()
                    .submitLabel(.done)
                    .onSubmit { activate() }
                    .font(.system(size: 15, weight: .semibold, design: .monospaced))
                    .foregroundStyle(.white)
                    .tint(violetBright)
                    .accessibilityIdentifier("license-field")
            }
            .padding(.horizontal, 12)
            .frame(height: 54)
            .background(Color.black.opacity(0.42), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .stroke(keyFocused ? violetBright.opacity(0.95) : violet.opacity(0.28), lineWidth: keyFocused ? 1.5 : 1)
            )
            .shadow(color: keyFocused ? violet.opacity(0.42) : .clear, radius: 14)
            .animation(.easeOut(duration: 0.22), value: keyFocused)

            Button(action: activate) {
                HStack(spacing: 10) {
                    if manager.isBusy {
                        ProgressView().tint(.white)
                    }
                    Text(manager.isBusy ? "VERIFYING…" : "Sign in")
                    if !manager.isBusy {
                        Image(systemName: "arrow.right")
                    }
                }
                .font(.system(size: 15, weight: .bold, design: .rounded))
                .foregroundStyle(.white)
                .frame(maxWidth: .infinity, minHeight: 52)
                .background(
                    LinearGradient(
                        colors: [Color(red: 0.22, green: 0.17, blue: 0.31), Color(red: 0.11, green: 0.09, blue: 0.17)],
                        startPoint: .top,
                        endPoint: .bottom
                    ),
                    in: RoundedRectangle(cornerRadius: 12, style: .continuous)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .stroke(violet.opacity(0.48), lineWidth: 1)
                )
                .shadow(color: violet.opacity(0.30), radius: 16, y: 6)
            }
            .buttonStyle(VesperNeonPressStyle())
            .disabled(key.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || manager.isBusy)
            .opacity(key.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? 0.50 : 1)
            .animation(.easeOut(duration: 0.20), value: manager.isBusy)
            .animation(.easeOut(duration: 0.20), value: key.isEmpty)
            .padding(.top, 8)

            if let message = manager.message {
                HStack(alignment: .top, spacing: 8) {
                    Image(systemName: manager.isActive ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                        .font(.system(size: 12, weight: .bold))
                        .foregroundStyle(manager.isActive ? Color(red: 0.50, green: 0.90, blue: 0.68) : violetBright)
                        .padding(.top, 1)
                    Text(message)
                        .font(.system(size: 12, weight: .bold, design: .rounded))
                        .foregroundStyle(.white.opacity(0.95))
                        .multilineTextAlignment(.leading)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: 0)
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 10)
                .background(violet.opacity(0.14), in: RoundedRectangle(cornerRadius: 11, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 11, style: .continuous)
                        .stroke(violet.opacity(0.38), lineWidth: 1)
                )
                .transition(.opacity.combined(with: .move(edge: .top)))
            }
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 20)
        .background(
            LinearGradient(
                colors: [Color(red: 0.085, green: 0.07, blue: 0.12), Color(red: 0.045, green: 0.038, blue: 0.07)],
                startPoint: .topLeading,
                endPoint: .bottomTrailing
            ),
            in: RoundedRectangle(cornerRadius: 20, style: .continuous)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 20, style: .continuous)
                .stroke(
                    LinearGradient(
                        colors: [violet.opacity(0.85), violetDeep.opacity(0.35), violet.opacity(0.60)],
                        startPoint: .topLeading,
                        endPoint: .bottomTrailing
                    ),
                    lineWidth: 1.2
                )
        )
        .shadow(color: Color.black.opacity(0.60), radius: 26, y: 14)
        .shadow(color: violet.opacity(0.22), radius: 26, y: 4)
        .rotation3DEffect(
            .degrees(entered ? 0 : -10),
            axis: (x: 1, y: 0, z: 0),
            perspective: 0.78
        )
        .modifier(VesperNeonShake(animatableData: shake))
        .animation(.spring(response: 0.35, dampingFraction: 0.82), value: manager.message)
    }

    private var footer: some View {
        HStack(spacing: 6) {
            Text("No account?")
                .foregroundStyle(.white.opacity(0.56))
            Button {
                if let url = URL(string: "https://t.me/YAGAMIxIOS") {
                    UIApplication.shared.open(url)
                }
            } label: {
                Text("BUY KEY")
                    .fontWeight(.heavy)
                    .foregroundStyle(violetBright)
                    .shadow(color: violet.opacity(0.85), radius: 8)
            }
            .buttonStyle(.plain)
            .accessibilityIdentifier("license-contact-owner")
        }
        .font(.system(size: 13, weight: .semibold, design: .rounded))
        .frame(maxWidth: .infinity, alignment: .center)
    }

    private func activate() {
        keyFocused = false
        UIImpactFeedbackGenerator(style: .light).impactOccurred()
        manager.activate(key: key)
    }
}

// MARK: - Neon building blocks

private struct NeonDrips: View {
    @State private var shimmer = false
    private let lengths: [CGFloat] = [0.34, 0.60, 0.88, 0.48, 0.76, 0.42, 1.0, 0.54, 0.82, 0.38, 0.68, 0.46]

    var body: some View {
        GeometryReader { geo in
            let width = geo.size.width
            let height = geo.size.height
            let count = lengths.count
            let slot = width / CGFloat(count)
            ZStack(alignment: .topLeading) {
                LinearGradient(
                    colors: [Color(red: 0.52, green: 0.28, blue: 0.95), Color(red: 0.86, green: 0.68, blue: 1.0)],
                    startPoint: .top,
                    endPoint: .bottom
                )
                .frame(width: width, height: 6)

                ForEach(0..<count, id: \.self) { index in
                    let dripWidth = slot * 0.66
                    Capsule(style: .continuous)
                        .fill(
                            LinearGradient(
                                colors: [Color(red: 0.55, green: 0.30, blue: 0.98), Color(red: 0.88, green: 0.72, blue: 1.0)],
                                startPoint: .top,
                                endPoint: .bottom
                            )
                        )
                        .frame(width: dripWidth, height: height * lengths[index])
                        .offset(x: slot * CGFloat(index) + (slot - dripWidth) / 2)
                        .shadow(color: Color(red: 0.62, green: 0.36, blue: 1.0).opacity(0.90), radius: 9)
                }
            }
            .opacity(shimmer ? 0.84 : 1)
            .animation(.easeInOut(duration: 2.4).repeatForever(autoreverses: true), value: shimmer)
        }
        .onAppear { shimmer = true }
        .accessibilityHidden(true)
    }
}

private struct UltraEgoLoginBackground: View {
    @State private var drift = false

    var body: some View {
        ZStack {
            LinearGradient(
                colors: [
                    Color(red: 0.055, green: 0.018, blue: 0.11),
                    Color(red: 0.012, green: 0.008, blue: 0.028),
                    Color.black
                ],
                startPoint: .top,
                endPoint: .bottom
            )

            Circle()
                .fill(Color(red: 0.49, green: 0.16, blue: 0.95).opacity(0.24))
                .frame(width: 270, height: 270)
                .blur(radius: 96)
                .offset(x: -110, y: drift ? -260 : -210)

            Circle()
                .fill(Color(red: 0.28, green: 0.08, blue: 0.68).opacity(0.18))
                .frame(width: 230, height: 230)
                .blur(radius: 90)
                .offset(x: 135, y: drift ? 250 : 205)
        }
        .ignoresSafeArea()
        .animation(.easeInOut(duration: 8).repeatForever(autoreverses: true), value: drift)
        .onAppear { drift = true }
    }
}

private struct VesperNeonPressStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .scaleEffect(configuration.isPressed ? 0.97 : 1)
            .brightness(configuration.isPressed ? -0.04 : 0)
            .animation(.spring(response: 0.25, dampingFraction: 0.80), value: configuration.isPressed)
    }
}

private struct VesperNeonShake: GeometryEffect {
    var travel: CGFloat = 7
    var animatableData: CGFloat

    func effectValue(size: CGSize) -> ProjectionTransform {
        let offset = travel * CGFloat(sin(Double(animatableData) * Double.pi * 4))
        return ProjectionTransform(CGAffineTransform(translationX: offset, y: 0))
    }
}
