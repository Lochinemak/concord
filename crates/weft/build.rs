use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use sha2::{Digest, Sha256};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=go");
    for var in [
        "CONCORD_DIST_RELEASE",
        "CONCORD_WEFT_REQUIRED",
        "CONCORD_WEFT_SHA256",
        "GO",
        "SDKROOT",
        "DEVELOPER_DIR",
        "MACOSX_DEPLOYMENT_TARGET",
    ] {
        println!("cargo:rerun-if-env-changed={var}");
    }
    let target = var("TARGET");
    let cc_var = format!("CC_{}", target.replace('-', "_"));
    println!("cargo:rerun-if-env-changed={cc_var}");

    let os = var("CARGO_CFG_TARGET_OS");
    let target_env = var("CARGO_CFG_TARGET_ENV");
    let arch = var("CARGO_CFG_TARGET_ARCH");
    let out_dir = PathBuf::from(var("OUT_DIR"));
    let sources = PathBuf::from(var("CARGO_MANIFEST_DIR")).join("go");
    let required = env::var_os("CONCORD_DIST_RELEASE").is_some()
        || env::var_os("CONCORD_WEFT_REQUIRED").is_some_and(|v| v == "1" || v == "true");

    let name = library_name(&os);
    let library = out_dir.join(name);
    let _ = remove(fs::remove_file(&library));

    match build(
        &os,
        &target_env,
        &arch,
        &cc_var,
        &sources,
        &out_dir,
        name,
        required,
    ) {
        Ok(pin) => {
            println!("cargo:rustc-env=CONCORD_WEFT_LIBRARY={name}");
            println!("cargo:rustc-env=CONCORD_WEFT_OUT_LIB={}", library.display());
            if required {
                println!(
                    "cargo:rustc-env=CONCORD_WEFT_SHA256={}",
                    pin.unwrap_or_default()
                );
            }
        }
        Err(why) => {
            println!("cargo:rerun-if-env-changed=PATH");
            if required {
                eprintln!("the weft library was not built: {why}");
                std::process::exit(1);
            }
            for line in format!("the weft library was not built: {why}").lines() {
                println!("cargo:warning={line}");
            }
        }
    }
}

struct BuildErr(String);

impl std::fmt::Display for BuildErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "build script passes Cargo target metadata directly without a wrapper struct"
)]
fn build(
    os: &str,
    target_env: &str,
    arch: &str,
    cc_var: &str,
    sources: &Path,
    out_dir: &Path,
    name: &str,
    required: bool,
) -> Result<Option<String>, BuildErr> {
    let (goos, goarch, goarm) = go_target(os, target_env, arch)
        .ok_or_else(|| BuildErr(format!("unsupported target {os}/{arch}/{target_env}")))?;
    let go = env::var_os("GO").unwrap_or_else(|| "go".into());
    let work = out_dir.join("work");
    let _ = remove(fs::remove_dir_all(&work));
    fs::create_dir_all(&work).map_err(|e| BuildErr(e.to_string()))?;
    let staged = work.join(name);

    let mut cmd = Command::new(&go);
    cmd.current_dir(sources)
        .env("CGO_ENABLED", "1")
        .env("GOOS", goos)
        .env("GOARCH", goarch)
        .args([
            "build",
            "-buildmode=c-shared",
            "-trimpath",
            "-buildvcs=false",
            "-ldflags",
            "-s -w -buildid=",
            "-o",
        ])
        .arg(&staged)
        .arg(".");
    if let Some(arm) = goarm {
        cmd.env("GOARM", arm);
    }
    if goos == "darwin" {
        let arch_flag = if goarch == "amd64" { "x86_64" } else { "arm64" };
        if let Ok(min) = env::var("MACOSX_DEPLOYMENT_TARGET")
            && !min.is_empty()
        {
            cmd.env(
                "CC",
                format!("clang -arch {arch_flag} -mmacosx-version-min={min}"),
            )
            .env("CGO_LDFLAGS", format!("-mmacosx-version-min={min}"));
        } else {
            cmd.env("CC", format!("clang -arch {arch_flag}"));
        }
    } else if goos == "windows" {
        if goarch == "arm64" {
            cmd.env("CC", "aarch64-w64-mingw32-clang");
        } else {
            cmd.env("CC", "gcc");
        }
    } else if let Ok(cc) = env::var(cc_var)
        && !cc.is_empty()
    {
        cmd.env("CC", cc);
    }

    let output = cmd
        .output()
        .map_err(|e| BuildErr(format!("go build: {e}")))?;
    if !output.status.success() {
        return Err(BuildErr(format!("go build exited with {}", output.status)));
    }
    if goos == "darwin" {
        let status = Command::new("codesign")
            .args(["--force", "--sign", "-"])
            .arg(&staged)
            .status()
            .map_err(|e| BuildErr(format!("codesign: {e}")))?;
        if !status.success() {
            return Err(BuildErr(format!("codesign exited with {status}")));
        }
    }
    let pin = if required && os != "android" {
        let bytes = fs::read(&staged).map_err(|e| BuildErr(e.to_string()))?;
        Some(
            Sha256::digest(bytes)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
        )
    } else {
        None
    };
    fs::rename(&staged, out_dir.join(name)).map_err(|e| BuildErr(e.to_string()))?;
    Ok(pin)
}

fn go_target(
    os: &str,
    target_env: &str,
    arch: &str,
) -> Option<(&'static str, &'static str, Option<&'static str>)> {
    if target_env == "ohos" {
        return None;
    }
    let goos = match os {
        "macos" => "darwin",
        "windows" => "windows",
        "linux" => "linux",
        "android" => "android",
        _ => return None,
    };
    let (goarch, goarm) = match (arch, goos) {
        ("aarch64", _) => ("arm64", None),
        ("x86_64", _) => ("amd64", None),
        ("arm", "android") => ("arm", Some("7")),
        _ => return None,
    };
    Some((goos, goarch, goarm))
}

fn library_name(os: &str) -> &'static str {
    match os {
        "windows" => "concord_weft.dll",
        "macos" | "ios" => "libconcord_weft.dylib",
        _ => "libconcord_weft.so",
    }
}

fn remove(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(err) if err.kind() != io::ErrorKind::NotFound => Err(err),
        _ => Ok(()),
    }
}

fn var(name: &str) -> String {
    env::var(name).unwrap_or_else(|err| panic!("{name}: {err}"))
}
