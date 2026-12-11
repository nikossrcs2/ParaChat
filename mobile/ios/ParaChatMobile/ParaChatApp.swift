import SwiftUI

@main
struct ParaChatApp: App {
    @StateObject private var model = MobileModel()

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(model)
        }
    }
}
