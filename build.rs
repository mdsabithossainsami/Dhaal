fn main() {
    println!("cargo:rustc-env=DHAAL_VERSION={}", env!("CARGO_PKG_VERSION").replace('+', "."));
    #[cfg(feature = "app")]
    {
        // Tauri does not watch the icon itself: without this line a new icon.ico never reaches dhaal.exe,
        // and with it the title bar, taskbar, shortcuts and installer.
        println!("cargo:rerun-if-changed=icons");
        tauri_build::build();
    }
}
