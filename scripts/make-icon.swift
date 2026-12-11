// Draws the app icon, a white key on a dark rounded square, and writes
// assets/AppIcon.icns. Run on a Mac from the repository root:
//
//   swift scripts/make-icon.swift
import AppKit

func draw(_ pixels: Int) -> Data {
    let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: pixels, pixelsHigh: pixels,
                               bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
                               colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    let cg = NSGraphicsContext.current!.cgContext
    // Everything below is drawn on a 1024-point canvas.
    cg.scaleBy(x: CGFloat(pixels) / 1024, y: CGFloat(pixels) / 1024)

    let tile = NSBezierPath(roundedRect: NSRect(x: 100, y: 100, width: 824, height: 824),
                            xRadius: 185, yRadius: 185)
    NSGradient(starting: NSColor(srgbRed: 0.09, green: 0.11, blue: 0.17, alpha: 1),
               ending: NSColor(srgbRed: 0.23, green: 0.29, blue: 0.42, alpha: 1))!.draw(in: tile, angle: 90)

    // The key lies along the x axis around the centre, then turns 45 degrees.
    cg.translateBy(x: 512, y: 512)
    cg.rotate(by: -.pi / 4)
    NSColor.white.setFill()

    let bow = NSBezierPath(ovalIn: NSRect(x: -300, y: -140, width: 280, height: 280))
    bow.append(NSBezierPath(ovalIn: NSRect(x: -230, y: -70, width: 140, height: 140)))
    bow.windingRule = .evenOdd
    bow.fill()

    for part in [NSRect(x: -45, y: -37, width: 345, height: 74),   // shaft
                 NSRect(x: 150, y: -130, width: 55, height: 110),  // teeth
                 NSRect(x: 245, y: -105, width: 55, height: 105)] {
        NSBezierPath(roundedRect: part, xRadius: 16, yRadius: 16).fill()
    }

    NSGraphicsContext.restoreGraphicsState()
    return rep.representation(using: .png, properties: [:])!
}

let fm = FileManager.default
let set = fm.temporaryDirectory.appendingPathComponent("AppIcon-\(UUID().uuidString).iconset")
try fm.createDirectory(at: set, withIntermediateDirectories: true)
defer { try? fm.removeItem(at: set) }
for size in [16, 32, 128, 256, 512] {
    try draw(size).write(to: set.appendingPathComponent("icon_\(size)x\(size).png"))
    try draw(size * 2).write(to: set.appendingPathComponent("icon_\(size)x\(size)@2x.png"))
}
let iconutil = Process()
iconutil.executableURL = URL(fileURLWithPath: "/usr/bin/iconutil")
iconutil.arguments = ["-c", "icns", set.path, "-o", "assets/AppIcon.icns"]
try iconutil.run()
iconutil.waitUntilExit()
exit(iconutil.terminationStatus)
