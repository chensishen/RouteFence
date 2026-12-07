import AppKit
import Foundation
import RouteGuardCore
import SwiftUI

@MainActor
final class RouteFenceAppDelegate: NSObject, NSApplicationDelegate {
    private var wakeObserver: NSObjectProtocol?

    func applicationDidFinishLaunching(_ notification: Notification) {
        // R10 / K3: 作为常规应用显示在 Dock 与 ⌘Tab 中
        NSApp.setActivationPolicy(.regular)

        // R9: 监听系统休眠唤醒，立即重探测 Clash 控制口并重新同步守护进程
        wakeObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.didWakeNotification,
            object: nil,
            queue: .main
        ) { _ in
            Task { @MainActor in
                await AppCoordinator.shared.handleSystemWake()
            }
        }

        AppCoordinator.shared.start()
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        // R4 / R9 / R10: 关闭主窗口后保留菜单栏常驻与后台围栏守护
        false
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if !flag {
            if let minimized = sender.windows.first(where: { $0.isMiniaturized }) {
                minimized.deminiaturize(nil)
                minimized.makeKeyAndOrderFront(nil)
            } else {
                AppCoordinator.shared.openMainWindowAction?()
            }
        }
        NSApp.activate(ignoringOtherApps: true)
        return true
    }

    func applicationWillTerminate(_ notification: Notification) {
        if let wakeObserver {
            NSWorkspace.shared.notificationCenter.removeObserver(wakeObserver)
            self.wakeObserver = nil
        }

        // R4: 停止全部后台循环，并在独立线程同步等待 IPC shutdown 完成，确保覆盖路由与 TUN 洁净卸载且不死锁主线程
        let handles = AppCoordinator.shared.prepareForTermination()
        guard handles.hasDaemon else { return }

        let semaphore = DispatchSemaphore(value: 0)
        let installer = handles.installer
        let ipcClient = handles.ipcClient
        Task.detached(priority: .userInitiated) {
            await installer.stopDaemonGracefully(ipcClient: ipcClient, timeoutSeconds: 2.5)
            semaphore.signal()
        }
        _ = semaphore.wait(timeout: .now() + 3.0)
    }
}

@main
struct RouteGuardApp: App {
    @NSApplicationDelegateAdaptor(RouteFenceAppDelegate.self) private var appDelegate
    @StateObject private var coordinator = AppCoordinator.shared

    var body: some Scene {
        Window("RouteFence 线路围栏", id: "main") {
            MainWindowView(coordinator: coordinator)
                .frame(minWidth: 880, minHeight: 580)
        }
        .windowStyle(.titleBar)
        .windowToolbarStyle(.unifiedCompact)
        .defaultSize(width: 1060, height: 700)

        MenuBarExtra {
            MenuBarView(coordinator: coordinator)
        } label: {
            MenuBarStatusIcon(light: coordinator.protectionEvaluation.statusLight)
        }
        .menuBarExtraStyle(.window)
    }
}

private struct MenuBarStatusIcon: View {
    let light: StatusLightColor

    @MainActor
    private static var imageCache: [StatusLightColor: NSImage] = [:]

    var body: some View {
        Image(nsImage: Self.cachedStatusImage(for: light))
            .accessibilityLabel("RouteFence 线路围栏")
    }

    @MainActor
    private static func cachedStatusImage(for light: StatusLightColor) -> NSImage {
        if let cached = imageCache[light] {
            return cached
        }
        let image = renderStatusImage(for: light)
        imageCache[light] = image
        return image
    }

    private static func renderStatusImage(for light: StatusLightColor) -> NSImage {
        let size = NSSize(width: 22, height: 18)
        let image = NSImage(size: size, flipped: false) { _ in
            let config = NSImage.SymbolConfiguration(pointSize: 13.5, weight: .semibold)
            if let symbol = NSImage(systemSymbolName: light.menuBarSymbolName, accessibilityDescription: nil)?
                .withSymbolConfiguration(config) {
                let tinted = symbol.copy() as? NSImage ?? symbol
                tinted.isTemplate = true
                let drawRect = NSRect(x: 1, y: 1, width: 15, height: 16)
                tinted.draw(in: drawRect, from: .zero, operation: .sourceOver, fraction: 1.0)
            }

            let dotColor: NSColor
            switch light {
            case .green: dotColor = .systemGreen
            case .purple: dotColor = .systemPurple
            case .yellow: dotColor = .systemOrange
            case .red: dotColor = .systemRed
            }

            let dotRect = NSRect(x: 14.5, y: 2.0, width: 6.5, height: 6.5)
            NSColor.windowBackgroundColor.withAlphaComponent(0.85).setFill()
            NSBezierPath(ovalIn: dotRect.insetBy(dx: -1.0, dy: -1.0)).fill()
            dotColor.setFill()
            NSBezierPath(ovalIn: dotRect).fill()
            return true
        }
        image.isTemplate = false
        return image
    }
}
