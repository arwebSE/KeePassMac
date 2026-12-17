import AppKit
import SwiftUI

func rgb(_ red: CGFloat, _ green: CGFloat, _ blue: CGFloat, alpha: CGFloat = 1) -> NSColor {
    NSColor(srgbRed: red, green: green, blue: blue, alpha: alpha)
}

func rounded(_ rect: CGRect, radius: CGFloat) -> NSBezierPath {
    NSBezierPath(cgPath: RoundedRectangle(cornerRadius: radius, style: .continuous).path(in: rect).cgPath)
}

func drawTile() {
    let tile = rounded(CGRect(x: 86, y: 86, width: 852, height: 852), radius: 198)
    let shadow = NSShadow()
    shadow.shadowColor = rgb(0.02, 0.06, 0.18, alpha: 0.42)
    shadow.shadowOffset = CGSize(width: 0, height: -15)
    shadow.shadowBlurRadius = 29

    NSGraphicsContext.saveGraphicsState()
    shadow.set()
    rgb(0.04, 0.12, 0.35).setFill()
    tile.fill()
    NSGraphicsContext.restoreGraphicsState()

    NSGradient(colors: [rgb(0.18, 0.48, 0.95), rgb(0.08, 0.25, 0.69), rgb(0.035, 0.10, 0.32)])!
        .draw(in: tile, angle: -65)

    NSGraphicsContext.saveGraphicsState()
    tile.addClip()
    NSGradient(starting: rgb(0.35, 0.80, 1, alpha: 0.55), ending: rgb(0.29, 0.64, 1, alpha: 0))!
        .draw(in: tile.bounds, relativeCenterPosition: NSPoint(x: -0.64, y: 0.70))
    NSGraphicsContext.restoreGraphicsState()

    let rim = tile.copy() as! NSBezierPath
    rim.windingRule = .evenOdd
    rim.append(rounded(CGRect(x: 92, y: 92, width: 840, height: 840), radius: 194))
    NSGradient(
        starting: rgb(0.85, 0.95, 1, alpha: 0.50),
        ending: rgb(0.44, 0.65, 1, alpha: 0.12)
    )!.draw(in: rim, angle: -68)
}

func keyProfile() -> NSBezierPath {
    let key = NSBezierPath()
    key.move(to: CGPoint(x: -306, y: 36))
    key.line(to: CGPoint(x: -14, y: 47))
    key.appendArc(withCenter: CGPoint(x: 148, y: 0), radius: 153,
                  startAngle: 161, endAngle: 199, clockwise: true)
    key.line(to: CGPoint(x: -172, y: -50))
    key.curve(to: CGPoint(x: -187, y: -65),
              controlPoint1: CGPoint(x: -181, y: -50), controlPoint2: CGPoint(x: -187, y: -56))
    key.line(to: CGPoint(x: -187, y: -80))
    key.curve(to: CGPoint(x: -201, y: -94),
              controlPoint1: CGPoint(x: -187, y: -88), controlPoint2: CGPoint(x: -193, y: -94))
    key.line(to: CGPoint(x: -237, y: -94))
    key.curve(to: CGPoint(x: -252, y: -79),
              controlPoint1: CGPoint(x: -245, y: -94), controlPoint2: CGPoint(x: -252, y: -87))
    key.line(to: CGPoint(x: -252, y: -58))
    key.line(to: CGPoint(x: -270, y: -58))
    key.line(to: CGPoint(x: -270, y: -68))
    key.curve(to: CGPoint(x: -284, y: -82),
              controlPoint1: CGPoint(x: -270, y: -76), controlPoint2: CGPoint(x: -276, y: -82))
    key.line(to: CGPoint(x: -307, y: -82))
    key.curve(to: CGPoint(x: -325, y: -63),
              controlPoint1: CGPoint(x: -317, y: -82), controlPoint2: CGPoint(x: -325, y: -74))
    key.line(to: CGPoint(x: -325, y: 17))
    key.curve(to: CGPoint(x: -306, y: 36),
              controlPoint1: CGPoint(x: -325, y: 28), controlPoint2: CGPoint(x: -317, y: 36))
    key.close()
    key.append(NSBezierPath(ovalIn: CGRect(x: 83, y: -65, width: 130, height: 130)))
    key.windingRule = .evenOdd

    let angle = 39 * CGFloat.pi / 180
    let transform = AffineTransform(m11: cos(angle), m12: sin(angle), m21: -sin(angle),
                                    m22: cos(angle), tX: 476, tY: 494)
    key.transform(using: transform)
    return key
}

func drawIcon() {
    drawTile()

    let vault = NSBezierPath(ovalIn: CGRect(x: 185, y: 185, width: 654, height: 654))
    NSGradient(
        starting: rgb(0.68, 0.86, 1, alpha: 0.31),
        ending: rgb(0.08, 0.19, 0.44, alpha: 0.36)
    )!.draw(in: vault, angle: -68)
    let bezel = vault.copy() as! NSBezierPath
    bezel.windingRule = .evenOdd
    bezel.appendOval(in: CGRect(x: 198, y: 198, width: 628, height: 628))
    NSGradient(
        starting: rgb(0.89, 0.96, 1, alpha: 0.64),
        ending: rgb(0.54, 0.73, 1, alpha: 0.22)
    )!.draw(in: bezel, angle: -70)

    let key = keyProfile()
    let bevel = key.copy() as! NSBezierPath
    bevel.transform(using: AffineTransform(translationByX: 0, byY: -17))

    let shadow = NSShadow()
    shadow.shadowColor = rgb(0.015, 0.04, 0.16, alpha: 0.58)
    shadow.shadowOffset = CGSize(width: 0, height: -20)
    shadow.shadowBlurRadius = 31

    NSGraphicsContext.saveGraphicsState()
    shadow.set()
    rgb(0.60, 0.31, 0.07).setFill()
    bevel.fill()
    NSGraphicsContext.restoreGraphicsState()

    NSGradient(colors: [rgb(1, 0.98, 0.78), rgb(1, 0.79, 0.37), rgb(0.91, 0.54, 0.15)])!
        .draw(in: key, angle: -75)
    key.lineWidth = 5
    rgb(1, 0.94, 0.73, alpha: 0.58).setStroke()
    key.stroke()
}

let output = URL(fileURLWithPath: CommandLine.arguments[1])
for (points, scale) in [(16, 1), (16, 2), (32, 1), (32, 2), (128, 1), (128, 2),
                        (256, 1), (256, 2), (512, 1), (512, 2)] {
    let pixels = points * scale
    let image = NSImage(size: NSSize(width: pixels, height: pixels), flipped: false) { _ in
        let context = NSGraphicsContext.current!.cgContext
        context.saveGState()
        context.scaleBy(x: CGFloat(pixels) / 1024, y: CGFloat(pixels) / 1024)
        drawIcon()
        context.restoreGState()
        return true
    }
    let bitmap = NSBitmapImageRep(data: image.tiffRepresentation!)!
    let suffix = scale == 2 ? "@2x" : ""
    let filename = "icon_\(points)x\(points)\(suffix).png"
    try bitmap.representation(using: .png, properties: [:])!
        .write(to: output.appendingPathComponent(filename))
}
