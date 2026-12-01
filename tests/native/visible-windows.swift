import CoreGraphics

// Owner PIDs do not require Screen Recording permission, unlike
// reading titles or capturing pixels on macOS.
let options: CGWindowListOption = [.optionOnScreenOnly, .excludeDesktopElements]
let windows = CGWindowListCopyWindowInfo(options, kCGNullWindowID) as? [[String: Any]] ?? []
for window in windows {
    if let pid = window[kCGWindowOwnerPID as String] as? Int {
        print(pid)
    }
}
