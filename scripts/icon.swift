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
    castShadow(tile, blur: 27, offset: CGSize(width: 0, height: -13), opacity: 0.58)
    material(tile) { x, y in
        let graphite = Color(0.029, 0.030, 0.040)
        let sky = Color(0.11, 0.12, 0.14) * highlight(x - 309, 536) * highlight(y - 941, 433)
        let glow = Color(0.049, 0.085, 0.17) * highlight(x - 702, 282) * highlight(y - 285, 217)
        let amber = Color(0.14, 0.079, 0.024) * highlight(x - 314, 218) * highlight(y - 400, 217)
        return graphite + sky + glow + amber
    }

    // Glancing light on the outside edge of the smoked glass.
    let rim = tile.copy() as! NSBezierPath
    rim.windingRule = .evenOdd
    rim.append(rounded(tile.bounds.insetBy(dx: 4, dy: 4), radius: 195))
    NSGradient(colors: [rgb(1, 1, 1, alpha: 0.48), rgb(1, 1, 1, alpha: 0.04),
                        rgb(0.78, 0.86, 1, alpha: 0.18)])!.draw(in: rim, angle: -62)
}

typealias Color = SIMD3<Double>

let front = CGRect(x: 246, y: 235, width: 532, height: 336)
let corner = 64.0
let arch = CGPoint(x: front.midX, y: 642)
let bendRadius = 162.0
let rodRadius = 41.0
let socketY = front.maxY + 14

func highlight(_ x: Double, _ width: Double) -> Double {
    let t = x / width
    return exp(-t * t)
}

func mix(_ a: Color, _ b: Color, _ fraction: Double) -> Color {
    a + (b - a) * min(1, max(0, fraction))
}

// The shackle is a bent round rod. Sample a studio reflection across each
// cross-section so the light wraps continuously from the legs over the arch.
func steel(_ x: Double, _ y: Double) -> Color {
    let dx = x - arch.x, dy = max(0, y - arch.y)
    let radius = max(1, hypot(dx, dy))
    let t = (radius - bendRadius) / rodRadius
    let side = dx / radius, top = dy / radius
    let reflection = 2 * asin(min(1, max(-1, t)))
    let u = reflection + 0.31 * side + 0.0007 * (y - arch.y)
    let sky = Color(0.73, 0.84, 0.96)
    let dark = Color(0.075, 0.105, 0.15)
    let white = Color(1, 1, 1)
    var metal = mix(dark, sky, 0.45 + 0.42 * cos(u - 1.4))
    metal = mix(metal, dark, (0.95 - 0.43 * top) * highlight(u + 0.51, 0.50))
    metal = mix(metal, white, 0.98 * highlight(u - 0.49, 0.49 + 0.18 * top))
    metal = mix(metal, white, 0.80 * highlight(u - 1.51, 0.32))
    metal = mix(metal, dark, 0.68 * highlight(u - 2.12, 0.34))
    metal = mix(metal, sky, 0.95 * highlight(u + 1.47, 0.41))
    metal = mix(metal, white, 0.72 * highlight(u + 1.67, 0.12))
    // The outer side picks up the dark studio and narrow window reflections.
    let shade = (1 + side) * 0.26
    metal = mix(metal, dark, shade * highlight(u - 0.92, 0.91))
    metal = mix(metal, white, 0.95 * highlight(u - 0.28, 0.19))
    metal = mix(metal, white, 0.17 * highlight(u + 0.99, 0.18))
    metal = mix(metal, sky, 0.28 * top * highlight(u + 0.4, 0.56))
    let brassReflection = highlight(t + 0.86, 0.28) * (0.22 + top * 0.19)
    metal = mix(metal, Color(1, 0.81, 0.55), brassReflection)
    metal = mix(metal, white, 0.74 * highlight(side + 0.55, 0.61) * highlight(u - 1.0, 0.97))
    metal *= 1 - 0.62 * highlight(y - socketY, 22)
    let reflected = mix(Color(1, 0.76, 0.47), Color(0.49, 0.68, 1), (side + 1) / 2)
    metal = mix(metal, reflected, 0.28 * highlight(t - 0.72, 0.33))
    metal += reflected * 0.66 * highlight(abs(t) - 0.96, 0.052)
    return metal
}

// Fine horizontal machining marks with a fixed seed for reproducible builds.
func grain(_ x: Int, _ y: Int) -> Double {
    var bits = UInt32(truncatingIfNeeded: x * 31337 + y * 7919)
    bits = (bits ^ (bits >> 16)) &* 0x7feb352d
    bits = (bits ^ (bits >> 15)) &* 0x846ca68b
    return Double(bits & 65535) / 65535 - 0.5
}

func brass(_ x: Double, _ y: Double) -> Color {
    let dx = x - front.midX, dy = y - front.midY
    let u = dx / (front.width / 2) - dy * 0.0023
    let shadow = Color(0.43, 0.235, 0.085)
    let gold = Color(0.94, 0.723, 0.393)
    let light = Color(1, 0.942, 0.727)
    var face = mix(shadow, gold, 0.54 + 0.0013 * dy - 0.22 * u)
    face = mix(face, light, 0.86 * highlight(u + 0.46, 0.40))
    face = mix(face, gold, 0.68 * highlight(u - 0.64, 0.39))
    face += 0.13 * highlight(u + 0.56, 0.12)

    // A rounded glass face over the brass. The edge catches warm light
    // from above and refracts cool light along the opposite lip.
    let qx = abs(dx) - front.width / 2 + corner
    let qy = abs(dy) - front.height / 2 + corner
    let edge = hypot(max(qx, 0), max(qy, 0)) + min(0, max(qx, qy))
    let angle = atan2(max(qy, 0), max(qx, 0))
    let nx = copysign(cos(angle), dx), ny = copysign(sin(angle), dy)
    let incidence = ny * 0.84 - nx * 0.54
    let depth = max(0, corner - edge)
    let bevel = exp(-depth / 16)
    let cool = Color(0.51, 0.73, 1)
    let warm = Color(1, 0.80, 0.42)
    let reflected = mix(cool, warm, 0.5 + 0.62 * incidence)
    let edgeLight = highlight(depth - 4, 3.8) * (0.50 + 0.54 * abs(incidence))
    let bottom = highlight(dy + 154, 61) * highlight(dx - 104, 232)
    let top = highlight(dy - 159, 68) * highlight(dx + 172, 156)
    face = mix(face, Color(0.15, 0.12, 0.14), 0.36 + 0.12 * u)
    face += Color(0.73, 0.35, 0.028) * top
    face = mix(face, cool, 0.66 * bottom)
    face *= 1 - 0.39 * highlight(depth - 15, 12)
    face += reflected * (0.46 * bevel + edgeLight)
    face += highlight(depth - 6, 4) * (top + bottom) * 0.61
    let row = Int(y), col = Int(x)
    return face + 0.013 * (grain(0, row) + grain(col, row))
}

func material(_ path: NSBezierPath, shade: (Double, Double) -> Color) {
    let rect = path.bounds.integral
    let w = Int(rect.width), h = Int(rect.height)
    let bitmap = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: w, pixelsHigh: h,
        bitsPerSample: 8, samplesPerPixel: 3, hasAlpha: false, isPlanar: false,
        colorSpaceName: .deviceRGB, bytesPerRow: w * 3, bitsPerPixel: 24)!
    for row in 0..<h {
        var dest = bitmap.bitmapData! + row * bitmap.bytesPerRow
        for col in 0..<w {
            let value = shade(rect.minX + Double(col) + 0.5, rect.maxY - Double(row) - 0.5)
            for channel in 0..<3 {
                dest[channel] = UInt8(clamping: Int(value[channel] * 255 + 0.5))
            }
            dest += 3
        }
    }
    NSGraphicsContext.saveGraphicsState()
    path.addClip()
    NSGraphicsContext.current!.cgContext.draw(bitmap.cgImage!, in: rect)
    NSGraphicsContext.restoreGraphicsState()
}

func castShadow(_ path: NSBezierPath, blur: CGFloat, offset: CGSize, opacity: CGFloat) {
    let shadow = NSShadow()
    shadow.shadowColor = rgb(0, 0, 0, alpha: opacity)
    shadow.shadowOffset = offset
    shadow.shadowBlurRadius = blur
    NSGraphicsContext.saveGraphicsState()
    shadow.set()
    rgb(0.21, 0.19, 0.16).setFill()
    path.fill()
    NSGraphicsContext.restoreGraphicsState()
}

func drawIcon() {
    drawTile()

    let left = arch.x - bendRadius, right = arch.x + bendRadius
    let shackle = CGMutablePath()
    shackle.move(to: CGPoint(x: left, y: front.maxY))
    shackle.addLine(to: CGPoint(x: left, y: arch.y))
    shackle.addArc(center: arch, radius: bendRadius, startAngle: .pi, endAngle: 0, clockwise: true)
    shackle.addLine(to: CGPoint(x: right, y: front.maxY))
    let metal = NSBezierPath(cgPath: shackle.copy(
        strokingWithWidth: 2 * rodRadius, lineCap: .butt, lineJoin: .round, miterLimit: 1
    ))
    castShadow(metal, blur: 22, offset: CGSize(width: 6, height: -13), opacity: 0.36)

    let body = NSBezierPath(roundedRect: front, xRadius: corner, yRadius: corner)
    let caseBack = NSBezierPath(roundedRect: front.offsetBy(dx: 0, dy: 22), xRadius: corner, yRadius: corner)
    castShadow(body, blur: 36, offset: CGSize(width: 7, height: -24), opacity: 0.46)
    castShadow(body, blur: 9, offset: CGSize(width: 1, height: -5), opacity: 0.32)
    material(caseBack) { x, y in
        let distance = abs(abs(x - arch.x) - bendRadius)
        let top = mix(Color(1, 0.91, 0.68), Color(0.77, 0.54, 0.25), (x - 280) / 490)
        let glint = 0.19 * highlight(x - 407, 59) - 0.24 * highlight(x - front.maxX, 29)
        let contact = 0.60 * highlight(distance, 57) * highlight(y - socketY, 14)
        return (top + glint + 0.015 * grain(Int(x), Int(y))) * (1 - contact)
    }
    // Elliptical sockets give the shackle a seat in the top face.
    let visibleRod = NSBezierPath(rect: CGRect(x: front.minX, y: socketY, width: front.width,
                                               height: metal.bounds.maxY - socketY))
    for center in [left, right] {
        let base = CGRect(x: center - rodRadius, y: socketY - 7, width: 2 * rodRadius, height: 14)
        rgb(0.27, 0.16, 0.06).setFill()
        NSBezierPath(ovalIn: base.insetBy(dx: -7, dy: -1.5)).fill()
        visibleRod.appendOval(in: base)
    }
    NSGraphicsContext.saveGraphicsState()
    visibleRod.addClip()
    material(metal, shade: steel)
    NSGraphicsContext.restoreGraphicsState()
    material(body, shade: brass)

    let keyway = NSBezierPath()
    keyway.appendArc(withCenter: CGPoint(x: 512, y: 451), radius: 47,
                     startAngle: 304, endAngle: 236, clockwise: false)
    keyway.line(to: CGPoint(x: 477, y: 371))
    keyway.curve(to: CGPoint(x: 489, y: 354),
                 controlPoint1: CGPoint(x: 474, y: 362), controlPoint2: CGPoint(x: 480, y: 354))
    keyway.line(to: CGPoint(x: 535, y: 354))
    keyway.curve(to: CGPoint(x: 547, y: 371),
                 controlPoint1: CGPoint(x: 544, y: 354), controlPoint2: CGPoint(x: 550, y: 362))
    keyway.close()
    keyway.transform(using: AffineTransform(translationByX: 0, byY: front.midY - keyway.bounds.midY - 2))
    // Light catches the lower lip of the recessed keyhole.
    keyway.lineWidth = 9
    keyway.lineJoinStyle = .round
    rgb(1, 0.91, 0.64, alpha: 0.83).setStroke()
    keyway.stroke()
    keyway.transform(using: AffineTransform(translationByX: 0, byY: 4))
    rgb(0.24, 0.13, 0.045).setStroke()
    keyway.stroke()
    NSGradient(starting: rgb(0.012, 0.014, 0.023), ending: rgb(0.11, 0.12, 0.16))!
        .draw(in: keyway, angle: -80)
}

// Render once at full resolution and filter down for the small Dock sizes.
let artwork = NSImage(size: NSSize(width: 1024, height: 1024), flipped: false) { _ in
    drawIcon()
    return true
}
let original = NSBitmapImageRep(data: artwork.tiffRepresentation!)!.cgImage!

let output = URL(fileURLWithPath: CommandLine.arguments[1])
for (points, scale) in [(16, 1), (16, 2), (32, 1), (32, 2), (128, 1), (128, 2),
                        (256, 1), (256, 2), (512, 1), (512, 2)] {
    let pixels = points * scale
    let image = NSImage(size: NSSize(width: pixels, height: pixels), flipped: false) { _ in
        let context = NSGraphicsContext.current!.cgContext
        context.interpolationQuality = .high
        context.draw(original, in: CGRect(x: 0, y: 0, width: pixels, height: pixels))
        return true
    }
    let bitmap = NSBitmapImageRep(data: image.tiffRepresentation!)!
    let suffix = scale == 2 ? "@2x" : ""
    let filename = "icon_\(points)x\(points)\(suffix).png"
    try bitmap.representation(using: .png, properties: [:])!
        .write(to: output.appendingPathComponent(filename))
}
