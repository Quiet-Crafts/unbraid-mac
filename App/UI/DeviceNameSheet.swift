import SwiftUI

/// The device name sheet: one name for this Mac, on the single-use guard.
struct DeviceNameSheet: View {
    let editor: TsLogin.DeviceNameEditor
    let token: TsLogin.DeviceNameEditor.Token
    /// The context the caller offered the token in; each fence compares the live one with it.
    let openedIn: TsLogin.KeyEditorContext
    /// Reads `Setup.localTailscaleName` at each fence. Nil is the default name.
    let readName: () -> String?
    /// The live context at the moment of a fence.
    let live: () -> TsLogin.KeyEditorContext?
    /// The caller's own compatibility answer (PMO D-8c): this sheet never decides it.
    let confirmed: () -> Bool
    /// The caller's setup write: nil stores the default name.
    let write: (String?) -> Void
    let onClose: () -> Void
    private let draft: String?

    @State private var typed = ""
    @State private var savedAtOpen: String?
    @State private var opened = false
    @State private var refusal: DeviceNameText.Refusal?

    /// `draft` seeds the field instead of the saved name, as `LocalNamesEditSheet` takes its draft.
    init(editor: TsLogin.DeviceNameEditor, token: TsLogin.DeviceNameEditor.Token, openedIn: TsLogin.KeyEditorContext,
         readName: @escaping () -> String?, draft: String? = nil, live: @escaping () -> TsLogin.KeyEditorContext?,
         confirmed: @escaping () -> Bool, write: @escaping (String?) -> Void, onClose: @escaping () -> Void) {
        self.editor = editor
        self.token = token
        self.openedIn = openedIn
        self.readName = readName
        self.draft = draft
        self.live = live
        self.confirmed = confirmed
        self.write = write
        self.onClose = onClose
    }

    private var text: DeviceNameText {
        DeviceNameText(saved: savedAtOpen, typed: typed, opened: opened, refusal: refusal)
    }

    var body: some View {
        let text = text
        SheetFrame(title: DeviceNameText.title, subtitle: DeviceNameText.subtitle) {
            DeviceNameField(label: DeviceNameText.label, placeholder: DeviceNameText.placeholder, typed: $typed,
                            hint: text.fieldError ?? text.fieldHint, invalid: text.fieldError != nil, error: text.saveError)
        } actions: {
            if text.canReset {
                Button(DeviceNameText.reset) { submit(.reset) }.contentButton()
            }
            Button(DeviceNameText.cancel, role: .cancel, action: onClose).keyboardShortcut(.cancelAction)
            Button(DeviceNameText.save) { submit(.rename(text.target ?? typed)) }
                .contentButton(prominent: true).keyboardShortcut(.defaultAction).disabled(!text.canSave)
        }
        .onAppear {
            guard !opened else { return }
            let saved = readName()
            let hostname = DeviceNameText.effective(saved)
            savedAtOpen = saved
            typed = draft ?? hostname
            opened = editor.open(token, current: live(), hostname: hostname)
            if !opened { refusal = DeviceNameText.refused(live: live(), openedIn: openedIn) }
        }
    }

    /// The guard decides. A refusal becomes the line under the buttons, and nothing is written.
    private func submit(_ change: TsLogin.DeviceNameEditor.Change) {
        guard let save = editor.beginSave(token, change: change, current: live(), hostname: DeviceNameText.effective(readName())) else {
            refusal = DeviceNameText.refused(live: live(), openedIn: openedIn)
            return
        }
        let accepted = confirmed()
        let context = live()
        let hostname = DeviceNameText.effective(readName())
        guard editor.completeSave(save, confirmed: accepted, current: context, hostname: hostname, write: write) else {
            refusal = DeviceNameText.refusal(live: context, openedIn: openedIn)
                ?? (!accepted && hostname == text.current ? .notConfirmed : .closed)
            return
        }
        onClose()
    }
}

struct DeviceNameField: View {
    let label: String
    let placeholder: String
    @Binding var typed: String
    let hint: String
    let invalid: Bool
    let error: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(label).font(.system(size: 13, weight: .medium))
            TextField(label, text: $typed, prompt: Text(placeholder))
                .labelsHidden().textFieldStyle(.roundedBorder).disableAutocorrection(true)
                .accessibilityLabel(label)
            Text(hint).font(.caption).foregroundStyle(invalid ? Ink.failedText : Ink.dim)
            if let error { Text(error).font(.caption).foregroundStyle(Ink.failedText) }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, Layout.gutter)
        .padding(.bottom, 18)
    }
}
