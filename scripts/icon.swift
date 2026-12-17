import AppKit

func rgb(_ red: CGFloat, _ green: CGFloat, _ blue: CGFloat, alpha: CGFloat = 1) -> NSColor {
    NSColor(srgbRed: red, green: green, blue: blue, alpha: alpha)
}

func rounded(_ rect: CGRect, radius: CGFloat) -> NSBezierPath {
    NSBezierPath(roundedRect: rect, xRadius: radius, yRadius: radius)
}

func drawIcon() {
    let tile = rounded(CGRect(x: 48, y: 48, width: 928, height: 928), radius: 218)
    NSGradient(
        starting: rgb(0.22, 0.68, 1),
        ending: rgb(0.09, 0.22, 0.61)
    )!.draw(in: tile, angle: -63)

    NSGraphicsContext.saveGraphicsState()
    tile.addClip()
    NSGradient(
        starting: rgb(0.68, 0.93, 1, alpha: 0.29),
        ending: rgb(0.38, 0.67, 1, alpha: 0)
    )!.draw(in: NSRect(x: 16, y: 322, width: 930, height: 758),
           relativeCenterPosition: NSPoint(x: -0.40, y: 0.45))
    NSGraphicsContext.restoreGraphicsState()

    let rim = rounded(CGRect(x: 50, y: 50, width: 924, height: 924), radius: 216)
    rgb(0.84, 0.94, 1, alpha: 0.24).setStroke()
    rim.lineWidth = 4
    rim.stroke()

    let shackle = NSBezierPath()
    shackle.move(to: CGPoint(x: 350, y: 550))
    shackle.line(to: CGPoint(x: 350, y: 649))
    shackle.curve(to: CGPoint(x: 674, y: 649),
                  controlPoint1: CGPoint(x: 350, y: 867),
                  controlPoint2: CGPoint(x: 674, y: 867))
    shackle.line(to: CGPoint(x: 674, y: 550))
    shackle.lineWidth = 72
    shackle.lineCapStyle = .round

    let face = rounded(CGRect(x: 270, y: 242, width: 484, height: 351), radius: 79)
    let faceShadow = NSShadow()
    faceShadow.shadowOffset = CGSize(width: 0, height: -22)
    faceShadow.shadowBlurRadius = 42
    faceShadow.shadowColor = rgb(0.01, 0.09, 0.33, alpha: 0.48)

    NSGraphicsContext.saveGraphicsState()
    faceShadow.set()
    rgb(0.77, 0.88, 0.99).setStroke()
    shackle.stroke()
    rgb(0.69, 0.82, 0.98).setFill()
    face.fill()
    NSGraphicsContext.restoreGraphicsState()

    shackle.lineWidth = 30
    rgb(0.98, 0.99, 1, alpha: 0.56).setStroke()
    shackle.stroke()

    NSGradient(
        starting: rgb(0.98, 1, 1),
        ending: rgb(0.66, 0.82, 0.99)
    )!.draw(in: face, angle: -76)
    rgb(1, 1, 1, alpha: 0.56).setStroke()
    face.lineWidth = 4
    face.stroke()

    // Build the circular head and tapered stem on the same centerline.
    let head = NSBezierPath(ovalIn: CGRect(x: 464, y: 394, width: 96, height: 96))
    let stem = NSBezierPath()
    stem.move(to: CGPoint(x: 493, y: 416))
    stem.line(to: CGPoint(x: 531, y: 416))
    stem.line(to: CGPoint(x: 544, y: 350))
    stem.line(to: CGPoint(x: 480, y: 350))
    stem.close()
    rgb(0.10, 0.25, 0.51).setFill()
    head.fill()
    stem.fill()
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
