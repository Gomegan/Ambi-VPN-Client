fn main() {
    println!("cargo:rerun-if-changed=../../assets/icon.ico");
    #[cfg(windows)]
    {
        let mut res = winresource::WindowsResource::new();
        let icon_path = std::path::Path::new("../../assets/icon.ico");
        if icon_path.exists() {
            res.set_icon_with_id("../../assets/icon.ico", "32512");
        }
        res.set("ProductName", "Ambi");
        res.set("FileDescription", "Ambi");
        res.set("OriginalFilename", "Ambi.exe");
        res.set("InternalName", "Ambi");
        res.set("LegalCopyright", "Ambi");
        if let Err(e) = res.compile() {
            panic!("winresource failed for ambi-ui: {e}");
        }
    }
}
