//! Build script that compiles the Slint UI only when the `gui` feature is enabled.

fn main() {
    #[cfg(feature = "gui")]
    {
        println!("cargo:rerun-if-changed=ui/app.slint");
        slint_build::compile("ui/app.slint").expect("failed to compile ui/app.slint");
    }
}
