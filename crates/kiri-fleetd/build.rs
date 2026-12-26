use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let dist_dir = manifest_dir.join("web").join("dist");
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let out_file = out_dir.join("embedded_web.rs");

    println!("cargo:rerun-if-changed=web/dist");

    let mut files: Vec<(String, PathBuf)> = Vec::new();
    if dist_dir.join("index.html").is_file() {
        collect_files(&dist_dir, &dist_dir, &mut files);
        files.sort_by(|a, b| a.0.cmp(&b.0));
    }

    let mut generated = String::from("pub const EMBEDDED_WEB_FILES: &[(&str, &[u8])] = &[\n");
    for (rel, abs) in &files {
        let abs_str = abs
            .to_str()
            .expect("web/dist file paths must be valid UTF-8");
        generated.push_str(&format!("    ({rel:?}, include_bytes!({abs_str:?})),\n"));
    }
    generated.push_str("];\n");

    let mut file = fs::File::create(&out_file).expect("failed to create embedded_web.rs");
    file.write_all(generated.as_bytes())
        .expect("failed to write embedded_web.rs");
}

fn collect_files(root: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .collect();
    paths.sort();

    for path in paths {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            if let Ok(rel) = path.strip_prefix(root) {
                println!("cargo:rerun-if-changed=web/dist/{}", to_web_path(rel));
            }
            collect_files(root, &path, out);
        } else if meta.is_file()
            && let Ok(rel) = path.strip_prefix(root)
        {
            let web_path = to_web_path(rel);
            println!("cargo:rerun-if-changed=web/dist/{web_path}");
            out.push((web_path, path));
        }
    }
}

fn to_web_path(rel: &Path) -> String {
    rel.components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}
