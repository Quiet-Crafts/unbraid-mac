import SwiftUI

extension ProtonSignInFlow: Identifiable {}

extension View {
    /// Presents the sign-in sheet for the flow it carries. A separate shown flag could open an empty sheet with no
    /// Cancel (live bug 2026-12-17): the sheet built its content from a stale reading of the flow.
    func protonSignInSheet(_ flow: Binding<ProtonSignInFlow?>) -> some View {
        sheet(item: flow) { ProtonSignInSheet(flow: $0) }
    }
}

/// The Proton sign-in sheet.
struct ProtonSignInSheet: View {
    @Bindable var flow: ProtonSignInFlow
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        SheetFrame(title: title, subtitle: flow.state == .entry ? "WireGuard key imported" : "") {
            VStack(alignment: .leading, spacing: 12) {
                content
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, Layout.gutter)
            .padding(.bottom, 18)
        } status: {
            Text("Kept out of screen sharing and captures where macOS allows.")
        } actions: {
            if flow.state != .signed {
                Button("Cancel", role: .cancel, action: close)
                    .keyboardShortcut(.cancelAction)
            }
            primary
        }
        .background { CaptureExclusion() }
        .onDisappear { flow.dismiss() }
    }

    // Android ProtonDirectDialog.kt:105-120 supplies the sign-in and code copy.
    private var title: String {
        switch flow.state {
        case .entry: "Sign In for Proton's Server List"
        case .signIn: "Sign in to Proton"
        case .code: "Two-factor authentication"
        case .error: "Couldn't sign in to Proton"
        case .human: "Human verification required"
        case .ended: "Proton session ended"
        case .signed: "Signed in to Proton"
        }
    }

    @ViewBuilder private var content: some View {
        switch flow.state {
        case .entry:
            Text("Get the server list directly from Proton.")
        case .signIn:
            Text("Get the server list directly from Proton. Your password is never saved.")
            VStack(alignment: .leading, spacing: 5) {
                Text("Proton username or email")
                TextField("Proton username or email", text: $flow.username, prompt: Text(""))
                    .accessibilityLabel("Proton username or email")
            }
            .disabled(flow.isWorking)
            VStack(alignment: .leading, spacing: 5) {
                Text("Proton password")
                SecureField("Proton password", text: $flow.password, prompt: Text(""))
                    .accessibilityLabel("Proton password")
            }
            .disabled(flow.isWorking)
            if flow.isWorking {
                ProgressView("Signing in…").controlSize(.small)
            }
        case .code(let issue):
            Text("Enter the six-digit code from your authenticator app.")
            SecureField("One-time code", text: Binding(get: { flow.code }, set: flow.setCode))
                .accessibilityLabel("One-time code")
                .disabled(!flow.isAwaitingCode)
            if let issue {
                Text(codeMessage(issue)).foregroundStyle(Ink.failedText)
            }
            if !flow.isAwaitingCode {
                ProgressView("Verifying…").controlSize(.small)
            }
        case .error(let failure):
            Text(errorMessage(failure)).foregroundStyle(Ink.failedText)
        case .human:
            Text("Proton asked for a human check, which this app can't do. Sign in at protonvpn.com in a browser, then try again here.")
        case .ended:
            Text("Your Proton session ended. Sign in again to update its server list.")
        case .signed:
            Text("Proton confirmed your sign-in.")
        }
    }

    @ViewBuilder private var primary: some View {
        switch flow.state {
        case .entry:
            primaryButton("Sign In", enabled: !flow.isWorking, action: flow.start)
        case .signIn:
            primaryButton("Sign In", enabled: flow.canSignIn, action: flow.submitPassword)
        case .code:
            primaryButton("Verify", enabled: flow.canVerify, action: flow.submitCode)
        case .error, .human:
            primaryButton("Try Again", enabled: !flow.isWorking, action: flow.backToForm)
        case .ended:
            primaryButton("Sign In Again", enabled: !flow.isWorking, action: flow.backToForm)
        case .signed:
            primaryButton("Done", action: close)
        }
    }

    private func primaryButton(_ title: String, enabled: Bool = true, action: @escaping () -> Void) -> some View {
        Button(title, action: action)
            .contentButton(prominent: true)
            .keyboardShortcut(.defaultAction)
            .disabled(!enabled)
    }

    private func close() {
        flow.dismiss()
        dismiss()
    }

    // Android ProtonAuth.kt:109-110,320-326 supplies the session and error copy.
    private func codeMessage(_ issue: ProtonAuth.CodeIssue) -> String {
        switch issue {
        case .invalidFormat: "Enter the six-digit code from your authenticator app."
        case .rejected: "That code didn't work. Enter the current six-digit code from your authenticator app."
        case .temporarilyUnavailable: "Proton VPN couldn't check that code right now. Try the next code, or sign in again later."
        }
    }

    private func errorMessage(_ failure: ProtonAuth.Failure) -> String {
        switch failure {
        case .invalidCredentials: "Proton VPN didn't accept that username or password."
        case .unsupportedSecondFactor: "This account's two-factor check wants a security key, which Proton's VPN API won't take. Add an authenticator app at account.protonvpn.com and try again."
        case .unverifiedServer, .proofFailed: "Proton VPN's reply couldn't be verified. Try again later."
        case .missingVPNScope: "This Proton account doesn't include Proton VPN."
        default: "Proton VPN couldn't sign you in right now. Try again later."
        }
    }
}
