#!/usr/bin/env swift
import AppKit
import CoreGraphics
import Foundation

// Pure Swift (AppKit/CoreGraphics) AppIcon generator for RouteFence（线路围栏）
// Usage: swift scripts/generate-icon.swift [output.icns] [source_png]
// Renders a custom source PNG inside the standard macOS squircle optical canvas,
// or falls back to procedural CoreGraphics drawing when no source PNG exists.

let outputPath: String = CommandLine.arguments.count > 1
    ? CommandLine.arguments[1]
    : "dist/AppIcon.icns"

let explicitSourcePath: String? = CommandLine.arguments.count > 2
    ? CommandLine.arguments[2]
    : nil

let repoRootURL = URL(fileURLWithPath: #filePath)
    .deletingLastPathComponent()
    .deletingLastPathComponent()

func resolveSourcePNGURL() -> URL? {
    let fm = FileManager.default
    var candidates: [URL] = []

    if let explicitSourcePath, !explicitSourcePath.isEmpty {
        candidates.append(URL(fileURLWithPath: explicitSourcePath))
    }
    candidates.append(repoRootURL.appendingPathComponent("Assets/Icons/AppIcon.png"))
    candidates.append(
        URL(fileURLWithPath: fm.currentDirectoryPath, isDirectory: true)
            .appendingPathComponent("Assets/Icons/AppIcon.png")
    )

    return candidates.first { fm.fileExists(atPath: $0.path) }
}

func loadCGImage(at url: URL) -> CGImage? {
    guard let data = try? Data(contentsOf: url),
          let bitmap = NSBitmapImageRep(data: data) else {
        return nil
    }
    return bitmap.cgImage
}

let resolvedSourceURL = resolveSourcePNGURL()
let sourceCGImage = resolvedSourceURL.flatMap(loadCGImage(at:))

let outputURL = URL(fileURLWithPath: outputPath)
let tempDir = FileManager.default.temporaryDirectory
    .appendingPathComponent("routefence-icon-\(UUID().uuidString)", isDirectory: true)
let iconsetURL = tempDir.appendingPathComponent("AppIcon.iconset", isDirectory: true)

try FileManager.default.createDirectory(at: iconsetURL, withIntermediateDirectories: true)
defer { try? FileManager.default.removeItem(at: tempDir) }

func renderPNG(pixelSize: Int, draw: (CGContext, CGFloat, CGColorSpace) -> Void) -> Data? {
    let size = CGFloat(pixelSize)
    guard let rep = NSBitmapImageRep(
        bitmapDataPlanes: nil,
        pixelsWide: pixelSize,
        pixelsHigh: pixelSize,
        bitsPerSample: 8,
        samplesPerPixel: 4,
        hasAlpha: true,
        isPlanar: false,
        colorSpaceName: .deviceRGB,
        bytesPerRow: 0,
        bitsPerPixel: 0
    ) else {
        return nil
    }
    rep.size = NSSize(width: size, height: size)

    guard let nsCtx = NSGraphicsContext(bitmapImageRep: rep) else {
        return nil
    }
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = nsCtx
    let ctx = nsCtx.cgContext
    ctx.setAllowsAntialiasing(true)
    ctx.setShouldAntialias(true)

    let colorSpace = CGColorSpaceCreateDeviceRGB()
    draw(ctx, size, colorSpace)

    NSGraphicsContext.restoreGraphicsState()
    return rep.representation(using: .png, properties: [:])
}

func hasTransparentCorners(_ image: CGImage) -> Bool {
    guard image.alphaInfo != .none && image.alphaInfo != .noneSkipFirst && image.alphaInfo != .noneSkipLast else {
        return false
    }
    var pixel: [UInt8] = [0, 0, 0, 255]
    let colorSpace = CGColorSpaceCreateDeviceRGB()
    guard let ctx = CGContext(
        data: &pixel,
        width: 1,
        height: 1,
        bitsPerComponent: 8,
        bytesPerRow: 4,
        space: colorSpace,
        bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
    ) else {
        return false
    }
    ctx.draw(image, in: CGRect(x: 0, y: 0, width: 1, height: 1))
    // Sample top-left pixel directly via cropping (0, 0, 1, 1)
    if let corner = image.cropping(to: CGRect(x: 0, y: 0, width: 1, height: 1)) {
        pixel = [0, 0, 0, 255]
        ctx.clear(CGRect(x: 0, y: 0, width: 1, height: 1))
        ctx.draw(corner, in: CGRect(x: 0, y: 0, width: 1, height: 1))
        return pixel[3] < 16
    }
    return false
}

func drawSourcePNGIcon(_ image: CGImage, pixelSize: Int) -> Data? {
    if hasTransparentCorners(image) {
        // Source PNG is already framed on a transparent macOS squircle canvas: scale cleanly edge-to-edge
        return renderPNG(pixelSize: pixelSize) { ctx, size, _ in
            ctx.interpolationQuality = .high
            ctx.draw(image, in: CGRect(x: 0, y: 0, width: size, height: size))
        }
    }

    return renderPNG(pixelSize: pixelSize) { ctx, size, colorSpace in
        let inset = size * 0.08
        let bgRect = CGRect(x: inset, y: inset, width: size - inset * 2, height: size - inset * 2)
        let cornerRadius = bgRect.width * 0.225
        let bgPath = CGPath(roundedRect: bgRect, cornerWidth: cornerRadius, cornerHeight: cornerRadius, transform: nil)

        // Subtle macOS Dock/Finder drop shadow inside the optical margin
        ctx.saveGState()
        ctx.setShadow(
            offset: CGSize(width: 0, height: -size * 0.015),
            blur: max(1.0, size * 0.028),
            color: CGColor(colorSpace: colorSpace, components: [0.0, 0.0, 0.0, 0.24])!
        )
        ctx.addPath(bgPath)
        ctx.setFillColor(CGColor(colorSpace: colorSpace, components: [1.0, 1.0, 1.0, 1.0])!)
        ctx.fillPath()
        ctx.restoreGState()

        // Aspect-fill source artwork clipped to the standard squircle canvas
        ctx.saveGState()
        ctx.addPath(bgPath)
        ctx.clip()
        ctx.interpolationQuality = .high

        let imgW = CGFloat(image.width)
        let imgH = CGFloat(image.height)
        let scale = max(bgRect.width / max(1, imgW), bgRect.height / max(1, imgH))
        let drawW = imgW * scale
        let drawH = imgH * scale
        let drawRect = CGRect(
            x: bgRect.midX - drawW * 0.5,
            y: bgRect.midY - drawH * 0.5,
            width: drawW,
            height: drawH
        )
        ctx.draw(image, in: drawRect)
        ctx.restoreGState()

        // Crisp translucent rim highlight
        ctx.saveGState()
        ctx.addPath(bgPath)
        ctx.setStrokeColor(CGColor(colorSpace: colorSpace, components: [1.0, 1.0, 1.0, 0.18])!)
        ctx.setLineWidth(max(1.0, size * 0.012))
        ctx.strokePath()
        ctx.restoreGState()
    }
}

func drawProceduralIcon(pixelSize: Int) -> Data? {
    renderPNG(pixelSize: pixelSize) { ctx, size, colorSpace in

    // 1. macOS app icon squircle canvas (inset ~8% for Apple icon optical grid)
    let inset = size * 0.08
    let bgRect = CGRect(x: inset, y: inset, width: size - inset * 2, height: size - inset * 2)
    let cornerRadius = bgRect.width * 0.225
    let bgPath = CGPath(roundedRect: bgRect, cornerWidth: cornerRadius, cornerHeight: cornerRadius, transform: nil)

    // Deep navy -> indigo background gradient
    ctx.saveGState()
    ctx.addPath(bgPath)
    ctx.clip()
    let bgColors = [
        CGColor(colorSpace: colorSpace, components: [0.06, 0.11, 0.22, 1.0])!,
        CGColor(colorSpace: colorSpace, components: [0.10, 0.19, 0.36, 1.0])!,
        CGColor(colorSpace: colorSpace, components: [0.07, 0.26, 0.34, 1.0])!
    ] as CFArray
    if let gradient = CGGradient(colorsSpace: colorSpace, colors: bgColors, locations: [0.0, 0.55, 1.0]) {
        ctx.drawLinearGradient(
            gradient,
            start: CGPoint(x: bgRect.minX, y: bgRect.maxY),
            end: CGPoint(x: bgRect.maxX, y: bgRect.minY),
            options: []
        )
    }

    // Subtle radial emerald glow behind shield
    let glowColors = [
        CGColor(colorSpace: colorSpace, components: [0.16, 0.85, 0.68, 0.30])!,
        CGColor(colorSpace: colorSpace, components: [0.16, 0.85, 0.68, 0.0])!
    ] as CFArray
    if let radial = CGGradient(colorsSpace: colorSpace, colors: glowColors, locations: [0.0, 1.0]) {
        let center = CGPoint(x: size * 0.5, y: size * 0.52)
        ctx.drawRadialGradient(radial, startCenter: center, startRadius: 0, endCenter: center, endRadius: bgRect.width * 0.48, options: [])
    }
    ctx.restoreGState()

    // Crisp rim highlight on squircle
    ctx.saveGState()
    ctx.addPath(bgPath)
    ctx.setStrokeColor(CGColor(colorSpace: colorSpace, components: [1.0, 1.0, 1.0, 0.16])!)
    ctx.setLineWidth(max(1.0, size * 0.012))
    ctx.strokePath()
    ctx.restoreGState()

    // 2. Central Shield path (representing protected RouteFence boundary)
    let cx = size * 0.5
    let shieldTop = size * 0.79
    let shieldShoulderY = size * 0.71
    let shieldHalfW = size * 0.27
    let shieldMidY = size * 0.45
    let shieldBottom = size * 0.20

    let shieldPath = CGMutablePath()
    shieldPath.move(to: CGPoint(x: cx, y: shieldTop))
    shieldPath.addLine(to: CGPoint(x: cx + shieldHalfW, y: shieldShoulderY))
    shieldPath.addCurve(
        to: CGPoint(x: cx, y: shieldBottom),
        control1: CGPoint(x: cx + shieldHalfW, y: shieldMidY),
        control2: CGPoint(x: cx + shieldHalfW * 0.52, y: shieldBottom + size * 0.08)
    )
    shieldPath.addCurve(
        to: CGPoint(x: cx - shieldHalfW, y: shieldShoulderY),
        control1: CGPoint(x: cx - shieldHalfW * 0.52, y: shieldBottom + size * 0.08),
        control2: CGPoint(x: cx - shieldHalfW, y: shieldMidY)
    )
    shieldPath.closeSubpath()

    // Shield gradient fill (teal -> emerald)
    ctx.saveGState()
    ctx.addPath(shieldPath)
    ctx.clip()
    let shieldColors = [
        CGColor(colorSpace: colorSpace, components: [0.10, 0.78, 0.65, 0.95])!,
        CGColor(colorSpace: colorSpace, components: [0.06, 0.55, 0.58, 0.95])!,
        CGColor(colorSpace: colorSpace, components: [0.07, 0.36, 0.48, 0.98])!
    ] as CFArray
    if let shieldGrad = CGGradient(colorsSpace: colorSpace, colors: shieldColors, locations: [0.0, 0.55, 1.0]) {
        ctx.drawLinearGradient(
            shieldGrad,
            start: CGPoint(x: cx, y: shieldTop),
            end: CGPoint(x: cx, y: shieldBottom),
            options: []
        )
    }

    // 3. Fence Posts & Rails clipped cleanly inside the shield (线路围栏 motif)
    let fenceColor = CGColor(colorSpace: colorSpace, components: [0.95, 1.0, 0.99, 0.92])!
    ctx.setFillColor(fenceColor)

    let postWidth = size * 0.048
    let postHeight = size * 0.34
    let postBottomY = size * 0.35
    let postOffsets: [CGFloat] = [-0.125, 0.0, 0.125]

    for offset in postOffsets {
        let px = cx + size * offset - postWidth * 0.5
        let postRect = CGRect(x: px, y: postBottomY, width: postWidth, height: postHeight)
        let tipHeight = postWidth * 0.72
        let postPath = CGMutablePath()
        postPath.move(to: CGPoint(x: postRect.minX, y: postRect.minY))
        postPath.addLine(to: CGPoint(x: postRect.maxX, y: postRect.minY))
        postPath.addLine(to: CGPoint(x: postRect.maxX, y: postRect.maxY - tipHeight))
        postPath.addLine(to: CGPoint(x: postRect.midX, y: postRect.maxY))
        postPath.addLine(to: CGPoint(x: postRect.minX, y: postRect.maxY - tipHeight))
        postPath.closeSubpath()
        ctx.addPath(postPath)
        ctx.fillPath()
    }

    // Two horizontal fence rails spanning across the posts
    let railWidth = size * 0.38
    let railHeight = size * 0.036
    let railYs: [CGFloat] = [size * 0.57, size * 0.43]
    for ry in railYs {
        let railRect = CGRect(x: cx - railWidth * 0.5, y: ry, width: railWidth, height: railHeight)
        let railPath = CGPath(roundedRect: railRect, cornerWidth: railHeight * 0.4, cornerHeight: railHeight * 0.4, transform: nil)
        ctx.addPath(railPath)
        ctx.fillPath()
    }
    ctx.restoreGState()

    // Shield crisp bright outline
    ctx.saveGState()
    ctx.addPath(shieldPath)
    ctx.setStrokeColor(CGColor(colorSpace: colorSpace, components: [0.72, 1.0, 0.93, 0.90])!)
    ctx.setLineWidth(max(1.2, size * 0.020))
    ctx.setLineJoin(.round)
    ctx.strokePath()
    ctx.restoreGState()
    }
}

let specs: [(name: String, pixels: Int)] = [
    ("icon_16x16.png", 16),
    ("icon_16x16@2x.png", 32),
    ("icon_32x32.png", 32),
    ("icon_32x32@2x.png", 64),
    ("icon_128x128.png", 128),
    ("icon_128x128@2x.png", 256),
    ("icon_256x256.png", 256),
    ("icon_256x256@2x.png", 512),
    ("icon_512x512.png", 512),
    ("icon_512x512@2x.png", 1024)
]

for spec in specs {
    let pngData: Data? = if let sourceCGImage {
        drawSourcePNGIcon(sourceCGImage, pixelSize: spec.pixels)
    } else {
        drawProceduralIcon(pixelSize: spec.pixels)
    }
    guard let pngData else {
        fputs("Failed to render \(spec.name)\n", stderr)
        exit(1)
    }
    try pngData.write(to: iconsetURL.appendingPathComponent(spec.name))
}

let parentDir = outputURL.deletingLastPathComponent()
try FileManager.default.createDirectory(at: parentDir, withIntermediateDirectories: true)

let iconutil = Process()
iconutil.executableURL = URL(fileURLWithPath: "/usr/bin/iconutil")
iconutil.arguments = ["-c", "icns", iconsetURL.path, "-o", outputURL.path]
try iconutil.run()
iconutil.waitUntilExit()

guard iconutil.terminationStatus == 0 else {
    fputs("iconutil failed with status \(iconutil.terminationStatus)\n", stderr)
    exit(iconutil.terminationStatus)
}

if sourceCGImage != nil, let resolvedSourceURL {
    print("Generated AppIcon from \(resolvedSourceURL.path): \(outputURL.path)")
} else {
    print("Generated AppIcon (procedural fallback): \(outputURL.path)")
}
