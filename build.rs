fn main() {
    // "26.12.25+5": the first part is for the updater, and people see 26.12.5.
    let (number, last) = env!("CARGO_PKG_VERSION").split_once('+').expect("a version like 26.12.25+5");
    println!("cargo:rustc-env=DHAAL_NUMBER={number}");
    println!("cargo:rustc-env=DHAAL_VERSION={}.{last}", number.rsplit_once('.').expect("three numbers").0);
    #[cfg(feature = "app")]
    {
        // Tauri does not watch the icon itself: without this line a new icon.ico never reaches dhaal.exe,
        // and with it the title bar, taskbar, shortcuts and installer.
        println!("cargo:rerun-if-changed=icons");
        tauri_build::build();
    }
}
