//! Find an image's config and layers inside an OCI image layout (a directory,
//! or a tar of one, as `skopeo copy ... oci:DIR` or `docker save` write) or a
//! legacy `docker save` / `podman save` archive. Every document read here is
//! untrusted: sizes are bounded, digests are checked, and archive member
//! names are looked up in an index, never opened as host paths.
use super::sha256;
use crate::json::{self, JsonVal};
use crate::linux as sys;
use std::{
    collections::HashMap,
    ffi::OsStr,
    fs::File,
    io::{self, BufReader, Read},
    os::{fd::AsFd, unix::fs::FileExt},
    path::Path,
};

/// Largest manifest, index or config document accepted.
const MAX_DOC: u64 = 4 * 1024 * 1024;
/// Nested image indexes followed before giving up.
const MAX_INDEX_DEPTH: usize = 4;

const REF_NAME: &str = "org.opencontainers.image.ref.name";

pub fn host_arch() -> &'static str {
    if cfg!(target_arch = "aarch64") {
        "arm64"
    } else if cfg!(target_arch = "x86_64") {
        "amd64"
    } else {
        "unsupported"
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Digest(pub String); // 64 lowercase hex characters (sha256)

impl Digest {
    pub fn parse(text: &str) -> Result<Self, String> {
        let hex = text.strip_prefix("sha256:").ok_or_else(|| {
            format!("unsupported digest {text:?}: only sha256 digests are supported")
        })?;
        if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(format!("malformed digest {text:?}"));
        }
        Ok(Self(hex.to_owned()))
    }

    pub fn full(&self) -> String {
        format!("sha256:{}", self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compression {
    /// Decided from the data's first bytes.
    Detect,
    Zstd,
}

#[derive(Debug, Clone)]
pub struct LayerRef {
    /// Member name in the image (`blobs/sha256/<hex>` or an archive path).
    pub name: String,
    /// Digest of the blob as stored (compressed), when the format records it.
    pub digest: Option<Digest>,
    pub size: Option<u64>,
    /// Digest of the uncompressed tar, from the config's `rootfs.diff_ids`.
    pub diff_id: Option<Digest>,
    pub compression: Compression,
}

/// The parts of the image config that Wisp uses.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ImageMeta {
    pub architecture: String,
    pub os: String,
    pub env: Vec<String>,
    pub working_dir: Option<String>,
    pub entrypoint: Option<Vec<String>>,
    pub cmd: Option<Vec<String>>,
    pub user: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Plan {
    pub format: &'static str,
    pub config_digest: Digest,
    pub manifest_digest: Option<Digest>,
    pub meta: ImageMeta,
    pub layers: Vec<LayerRef>,
}

/// Where image files come from.
pub enum Source {
    Dir(std::os::fd::OwnedFd),
    /// An uncompressed tar archive and the offset and size of each regular
    /// file in it, by normalized name.
    Archive { file: File, members: HashMap<String, (u64, u64)> },
}

struct Counting<R> {
    inner: R,
    pos: u64,
}

impl<R: Read> Read for Counting<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.pos += n as u64;
        Ok(n)
    }
}

/// Reads `len` bytes of `file` starting at `offset`, without moving any
/// shared file position.
struct Section<'a> {
    file: &'a File,
    pos: u64,
    end: u64,
}

impl Read for Section<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let want = (buf.len() as u64).min(self.end - self.pos) as usize;
        if want == 0 {
            return Ok(0);
        }
        let n = self.file.read_at(&mut buf[..want], self.pos)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "image archive is truncated"));
        }
        self.pos += n as u64;
        Ok(n)
    }
}

fn normalize_member(name: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(name).ok()?;
    let mut parts = Vec::new();
    for part in text.split('/') {
        match part {
            "" | "." => {}
            ".." => return None,
            other => parts.push(other),
        }
    }
    (!parts.is_empty()).then(|| parts.join("/"))
}

fn blob_name(digest: &Digest) -> String {
    format!("blobs/sha256/{}", digest.0)
}

impl Source {
    pub fn open(path: &Path) -> Result<Self, String> {
        let fd = sys::openat_fd(None, path.as_os_str(), sys::O_RDONLY | sys::O_NONBLOCK, 0)
            .map_err(|e| format!("open image {}: {e}", path.display()))?;
        let file = File::from(fd);
        let meta = file.metadata().map_err(|e| format!("stat image {}: {e}", path.display()))?;
        if meta.is_dir() {
            return Ok(Source::Dir(file.into()));
        }
        if !meta.is_file() {
            return Err(format!("image {} must be a directory or a tar file", path.display()));
        }
        let mut magic = [0_u8; 4];
        let n = file.read_at(&mut magic, 0).map_err(|e| format!("read image {}: {e}", path.display()))?;
        if n >= 2 && magic[..2] == [0x1f, 0x8b] {
            return Err(format!(
                "image archive {} is gzip-compressed; decompress it first (for example with gunzip)",
                path.display()
            ));
        }
        let mut reader = super::tar::TarReader::new(Counting { inner: BufReader::new(&file), pos: 0 });
        let mut members = HashMap::new();
        while let Some(entry) = reader
            .next_entry()
            .map_err(|e| format!("read image archive {}: {e}", path.display()))?
        {
            if entry.kind != super::tar::Kind::File {
                continue;
            }
            let Some(name) = normalize_member(&entry.path) else {
                continue;
            };
            // `next_entry` has consumed exactly the headers: data starts here.
            members.insert(name, (reader_pos(&reader), entry.size));
            if members.len() > 100_000 {
                return Err("image archive has too many members".into());
            }
        }
        Ok(Source::Archive { file, members })
    }

    fn open_member(&self, name: &str) -> Result<(Box<dyn Read + '_>, u64), String> {
        match self {
            Source::Dir(root) => {
                let mut dir = root.try_clone().map_err(|e| format!("open image: {e}"))?;
                let parts: Vec<&str> = name.split('/').collect();
                let (last, parents) = parts.split_last().ok_or("empty image member name")?;
                for part in parents {
                    dir = sys::openat_fd(
                        Some(dir.as_fd()),
                        OsStr::new(part),
                        sys::O_RDONLY | sys::O_DIRECTORY | sys::O_NOFOLLOW,
                        0,
                    )
                    .map_err(|e| format!("open image directory {part}: {e}"))?;
                }
                let fd = sys::openat_fd(
                    Some(dir.as_fd()),
                    OsStr::new(last),
                    sys::O_RDONLY | sys::O_NOFOLLOW | sys::O_NONBLOCK,
                    0,
                )
                .map_err(|e| format!("open image file {name}: {e}"))?;
                let file = File::from(fd);
                let meta = file.metadata().map_err(|e| format!("stat image file {name}: {e}"))?;
                if !meta.is_file() {
                    return Err(format!("image file {name} is not a regular file"));
                }
                Ok((Box::new(BufReader::with_capacity(256 * 1024, file)), meta.len()))
            }
            Source::Archive { file, members } => {
                let &(offset, size) = members
                    .get(name)
                    .ok_or_else(|| format!("image archive has no file {name}"))?;
                let section = Section { file, pos: offset, end: offset.saturating_add(size) };
                Ok((Box::new(BufReader::with_capacity(256 * 1024, section)), size))
            }
        }
    }

    pub fn has(&self, name: &str) -> bool {
        match self {
            Source::Dir(_) => self.open_member(name).is_ok(),
            Source::Archive { members, .. } => members.contains_key(name),
        }
    }

    /// Open a blob; when `expected` is given its size must match.
    pub fn open_blob(&self, name: &str, expected: Option<u64>) -> Result<(Box<dyn Read + '_>, u64), String> {
        let (reader, size) = self.open_member(name)?;
        if let Some(expected) = expected {
            if expected != size {
                return Err(format!("image file {name} is {size} bytes, but its descriptor says {expected}"));
            }
        }
        Ok((reader, size))
    }

    /// Read a small JSON document, checking its digest when one is given.
    fn read_doc(&self, name: &str, digest: Option<&Digest>, size: Option<u64>) -> Result<(JsonVal, Digest), String> {
        let (reader, len) = self.open_blob(name, size)?;
        if len > MAX_DOC {
            return Err(format!("image file {name} is too large ({len} bytes)"));
        }
        let mut data = Vec::with_capacity(len as usize);
        reader
            .take(MAX_DOC + 1)
            .read_to_end(&mut data)
            .map_err(|e| format!("read image file {name}: {e}"))?;
        let mut hasher = sha256::Sha256::default();
        hasher.update(&data);
        let actual = Digest(sha256::hex(&hasher.finish()));
        if let Some(digest) = digest {
            if *digest != actual {
                return Err(format!("image file {name} does not match its digest {}", digest.full()));
            }
        }
        let text = std::str::from_utf8(&data).map_err(|_| format!("image file {name} is not UTF-8"))?;
        let value = json::parse(text).map_err(|e| format!("image file {name}: {e}"))?;
        Ok((value, actual))
    }
}

fn reader_pos<R: Read>(reader: &super::tar::TarReader<Counting<R>>) -> u64 {
    reader.get_ref().pos
}

fn string_list(value: Option<&JsonVal>, what: &str) -> Result<Option<Vec<String>>, String> {
    match value {
        None | Some(JsonVal::Null) => Ok(None),
        Some(JsonVal::Arr(items)) => items
            .iter()
            .map(|item| item.as_str().map(str::to_owned).ok_or_else(|| format!("{what} must hold only strings")))
            .collect::<Result<Vec<_>, _>>()
            .map(Some),
        Some(_) => Err(format!("{what} must be a list of strings")),
    }
}

fn optional_str(value: Option<&JsonVal>, what: &str) -> Result<Option<String>, String> {
    match value {
        None | Some(JsonVal::Null) => Ok(None),
        Some(JsonVal::Str(s)) if s.is_empty() => Ok(None),
        Some(JsonVal::Str(s)) => Ok(Some(s.clone())),
        Some(_) => Err(format!("{what} must be a string")),
    }
}

fn parse_config(doc: &JsonVal) -> Result<(ImageMeta, Vec<Digest>), String> {
    let field = |key: &str| optional_str(doc.get(key), &format!("image config {key}"));
    let architecture = field("architecture")?.unwrap_or_default();
    let os = field("os")?.unwrap_or_default();
    let config = doc.get("config");
    let get = |key: &str| config.and_then(|c| c.get(key));
    let meta = ImageMeta {
        architecture,
        os,
        env: string_list(get("Env"), "image config Env")?.unwrap_or_default(),
        working_dir: optional_str(get("WorkingDir"), "image config WorkingDir")?,
        entrypoint: string_list(get("Entrypoint"), "image config Entrypoint")?,
        cmd: string_list(get("Cmd"), "image config Cmd")?,
        user: optional_str(get("User"), "image config User")?,
    };
    let diff_ids = match doc.get("rootfs").and_then(|r| r.get("diff_ids")) {
        Some(JsonVal::Arr(items)) => items
            .iter()
            .map(|item| item.as_str().ok_or("diff_ids must be strings".to_string()).and_then(Digest::parse))
            .collect::<Result<Vec<_>, _>>()?,
        _ => return Err("image config has no rootfs.diff_ids".into()),
    };
    Ok((meta, diff_ids))
}

fn check_platform(meta: &ImageMeta) -> Result<(), String> {
    if meta.os != "linux" {
        return Err(format!("image is for os {:?}; Wisp runs only linux images", meta.os));
    }
    if meta.architecture != host_arch() {
        return Err(format!(
            "image is for architecture {:?}, but this host is {}",
            meta.architecture,
            host_arch()
        ));
    }
    Ok(())
}

struct Descriptor {
    media_type: String,
    digest: Digest,
    size: u64,
    platform: Option<(String, String)>,
    ref_name: Option<String>,
}

fn descriptor(value: &JsonVal) -> Result<Descriptor, String> {
    let digest = Digest::parse(value.get("digest").and_then(JsonVal::as_str).ok_or("descriptor has no digest")?)?;
    let size = value
        .get("size")
        .and_then(JsonVal::as_i64)
        .and_then(|n| u64::try_from(n).ok())
        .ok_or("descriptor has no valid size")?;
    let media_type = value.get("mediaType").and_then(JsonVal::as_str).unwrap_or_default().to_owned();
    let platform = value.get("platform").map(|p| {
        let s = |k: &str| p.get(k).and_then(JsonVal::as_str).unwrap_or_default().to_owned();
        (s("os"), s("architecture"))
    });
    let ref_name = value
        .get("annotations")
        .and_then(|a| a.get(REF_NAME))
        .and_then(JsonVal::as_str)
        .map(str::to_owned);
    Ok(Descriptor { media_type, digest, size, platform, ref_name })
}

fn is_index_type(media_type: &str) -> bool {
    matches!(
        media_type,
        "application/vnd.oci.image.index.v1+json" | "application/vnd.docker.distribution.manifest.list.v2+json"
    )
}

/// Collect the image manifests under `manifests` that match the host
/// platform, following nested indexes.
fn collect(
    source: &Source,
    manifests: &[JsonVal],
    reference: Option<&str>,
    depth: usize,
    found: &mut Vec<(Descriptor, JsonVal)>,
    seen_platforms: &mut Vec<String>,
) -> Result<(), String> {
    if depth > MAX_INDEX_DEPTH {
        return Err("image indexes are nested too deeply".into());
    }
    for item in manifests {
        let desc = descriptor(item)?;
        if depth == 0 {
            if let Some(want) = reference {
                if desc.ref_name.as_deref() != Some(want) {
                    continue;
                }
            }
        }
        if let Some((os, arch)) = &desc.platform {
            seen_platforms.push(format!("{os}/{arch}"));
            if os != "linux" || arch != host_arch() {
                continue;
            }
        }
        let (doc, _) = source.read_doc(&blob_name(&desc.digest), Some(&desc.digest), Some(desc.size))?;
        let nested = doc.get("manifests").and_then(JsonVal::as_array);
        if is_index_type(&desc.media_type) || (desc.media_type.is_empty() && nested.is_some()) {
            collect(source, nested.unwrap_or_default(), None, depth + 1, found, seen_platforms)?;
        } else {
            found.push((desc, doc));
        }
    }
    Ok(())
}

fn layer_compression(media_type: &str) -> Result<Compression, String> {
    match media_type {
        "application/vnd.oci.image.layer.v1.tar"
        | "application/vnd.oci.image.layer.v1.tar+gzip"
        | "application/vnd.docker.image.rootfs.diff.tar.gzip"
        | "application/vnd.docker.image.rootfs.diff.tar"
        | "" => Ok(Compression::Detect),
        "application/vnd.oci.image.layer.v1.tar+zstd" => Ok(Compression::Zstd),
        "application/vnd.oci.image.layer.nondistributable.v1.tar"
        | "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip"
        | "application/vnd.docker.image.rootfs.foreign.diff.tar.gzip" => {
            Err("image has a non-distributable (foreign) layer, which is not supported".into())
        }
        other => Err(format!("unsupported layer media type {other:?}")),
    }
}

fn oci_plan(source: &Source, reference: Option<&str>) -> Result<Plan, String> {
    let (index, _) = source.read_doc("index.json", None, None)?;
    let manifests = index
        .get("manifests")
        .and_then(JsonVal::as_array)
        .ok_or("index.json has no manifests list")?;
    let mut found = Vec::new();
    let mut seen = Vec::new();
    collect(source, manifests, reference, 0, &mut found, &mut seen)?;
    let (desc, manifest) = match found.len() {
        1 => found.pop().expect("one manifest"),
        0 => {
            let wanted = reference.map(|r| format!(" named {r:?}")).unwrap_or_default();
            seen.sort();
            seen.dedup();
            let platforms = if seen.is_empty() { String::new() } else { format!(" (found: {})", seen.join(", ")) };
            return Err(format!("no linux/{} image{wanted} in this layout{platforms}", host_arch()));
        }
        _ => {
            let mut names: Vec<String> = found.iter().filter_map(|(d, _)| d.ref_name.clone()).collect();
            names.sort();
            names.dedup();
            return Err(if reference.is_none() && !names.is_empty() {
                format!("the layout holds several images; choose one with --ref ({})", names.join(", "))
            } else {
                "the layout holds several images for this platform; Wisp cannot choose one".into()
            });
        }
    };
    let config_desc = descriptor(manifest.get("config").ok_or("manifest has no config")?)?;
    let (config, config_digest) =
        source.read_doc(&blob_name(&config_desc.digest), Some(&config_desc.digest), Some(config_desc.size))?;
    let (meta, diff_ids) = parse_config(&config)?;
    check_platform(&meta)?;
    let layer_docs = manifest
        .get("layers")
        .and_then(JsonVal::as_array)
        .ok_or("manifest has no layers list")?;
    if layer_docs.len() != diff_ids.len() {
        return Err(format!(
            "manifest lists {} layers but the config lists {} diff_ids",
            layer_docs.len(),
            diff_ids.len()
        ));
    }
    let mut layers = Vec::new();
    for (doc, diff_id) in layer_docs.iter().zip(diff_ids) {
        let layer = descriptor(doc)?;
        layers.push(LayerRef {
            name: blob_name(&layer.digest),
            compression: layer_compression(&layer.media_type)?,
            digest: Some(layer.digest),
            size: Some(layer.size),
            diff_id: Some(diff_id),
        });
    }
    Ok(Plan { format: "oci", config_digest, manifest_digest: Some(desc.digest), meta, layers })
}

fn docker_plan(source: &Source, reference: Option<&str>) -> Result<Plan, String> {
    let (doc, _) = source.read_doc("manifest.json", None, None)?;
    let entries = doc.as_array().ok_or("manifest.json must be a list")?;
    let tags = |entry: &JsonVal| -> Vec<String> {
        entry
            .get("RepoTags")
            .and_then(JsonVal::as_array)
            .unwrap_or_default()
            .iter()
            .filter_map(|t| t.as_str().map(str::to_owned))
            .collect()
    };
    let chosen: Vec<&JsonVal> = match reference {
        Some(want) => entries.iter().filter(|e| tags(e).iter().any(|t| t == want)).collect(),
        None => entries.iter().collect(),
    };
    let entry = match chosen.as_slice() {
        [one] => *one,
        [] => return Err(format!("no image tagged {:?} in this archive", reference.unwrap_or_default())),
        _ => {
            let names: Vec<String> = entries.iter().flat_map(tags).collect();
            return Err(format!("the archive holds several images; choose one with --ref ({})", names.join(", ")));
        }
    };
    let config_name = entry.get("Config").and_then(JsonVal::as_str).ok_or("manifest.json entry has no Config")?;
    let config_name = normalize_member(config_name.as_bytes()).ok_or("invalid Config name")?;
    // The config's name encodes its digest (`<hex>.json` or `blobs/sha256/<hex>`).
    let stem = config_name.rsplit('/').next().unwrap_or_default();
    let named = Digest::parse(&format!("sha256:{}", stem.strip_suffix(".json").unwrap_or(stem)))
        .map_err(|_| format!("config file name {config_name:?} does not name its sha256 digest"))?;
    let (config, config_digest) = source.read_doc(&config_name, Some(&named), None)?;
    let (meta, diff_ids) = parse_config(&config)?;
    check_platform(&meta)?;
    let layer_names = string_list(entry.get("Layers"), "manifest.json Layers")?.unwrap_or_default();
    if layer_names.len() != diff_ids.len() {
        return Err(format!(
            "manifest.json lists {} layers but the config lists {} diff_ids",
            layer_names.len(),
            diff_ids.len()
        ));
    }
    let mut layers = Vec::new();
    for (name, diff_id) in layer_names.iter().zip(diff_ids) {
        let name = normalize_member(name.as_bytes()).ok_or_else(|| format!("invalid layer name {name:?}"))?;
        // Newer archives store layers as blobs named by their own digest.
        let digest = name.strip_prefix("blobs/sha256/").and_then(|hex| Digest::parse(&format!("sha256:{hex}")).ok());
        layers.push(LayerRef { name, digest, size: None, diff_id: Some(diff_id), compression: Compression::Detect });
    }
    Ok(Plan { format: "docker-archive", config_digest, manifest_digest: None, meta, layers })
}

/// Read the image's metadata and choose its manifest. No layer is read yet.
pub fn plan(source: &Source, reference: Option<&str>) -> Result<Plan, String> {
    if source.has("index.json") && source.has("oci-layout") {
        oci_plan(source, reference)
    } else if source.has("manifest.json") {
        docker_plan(source, reference)
    } else {
        Err("not an OCI image layout (no index.json and oci-layout) or a docker save archive (no manifest.json)".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_digests_and_member_names() {
        let hex = "a".repeat(64);
        assert_eq!(Digest::parse(&format!("sha256:{hex}")).unwrap().0, hex);
        assert!(Digest::parse(&format!("sha512:{hex}")).is_err());
        assert!(Digest::parse(&format!("sha256:{}", "A".repeat(64))).is_err());
        assert!(Digest::parse("sha256:../../etc/passwd").is_err());
        assert_eq!(normalize_member(b"./blobs//sha256/x").as_deref(), Some("blobs/sha256/x"));
        assert_eq!(normalize_member(b"../x"), None);
        assert_eq!(normalize_member(b"./"), None);
    }

    #[test]
    fn reads_config_fields_and_rejects_wrong_platforms() {
        let doc = json::parse(&format!(
            r#"{{"architecture":"{}","os":"linux","config":{{"Env":["PATH=/usr/bin","A=b=c"],"WorkingDir":"/app","Entrypoint":null,"Cmd":["sh"],"User":"1000"}},"rootfs":{{"type":"layers","diff_ids":["sha256:{}"]}}}}"#,
            host_arch(),
            "0".repeat(64)
        ))
        .unwrap();
        let (meta, diff_ids) = parse_config(&doc).unwrap();
        assert_eq!(meta.env, ["PATH=/usr/bin", "A=b=c"]);
        assert_eq!(meta.working_dir.as_deref(), Some("/app"));
        assert_eq!(meta.entrypoint, None);
        assert_eq!(meta.cmd, Some(vec!["sh".to_string()]));
        assert_eq!(meta.user.as_deref(), Some("1000"));
        assert_eq!(diff_ids.len(), 1);
        check_platform(&meta).unwrap();
        let other = ImageMeta { architecture: "s390x".into(), ..meta.clone() };
        assert!(check_platform(&other).unwrap_err().contains("s390x"));
        assert!(check_platform(&ImageMeta { os: "windows".into(), ..meta }).is_err());
        assert!(parse_config(&json::parse(r#"{"config":{"Env":[1]},"rootfs":{"diff_ids":[]}}"#).unwrap()).is_err());
        assert!(parse_config(&json::parse(r#"{"config":{}}"#).unwrap()).is_err());
    }

    #[test]
    fn classifies_layer_media_types() {
        assert_eq!(layer_compression("application/vnd.oci.image.layer.v1.tar+gzip").unwrap(), Compression::Detect);
        assert_eq!(layer_compression("application/vnd.oci.image.layer.v1.tar+zstd").unwrap(), Compression::Zstd);
        assert!(layer_compression("application/vnd.docker.image.rootfs.foreign.diff.tar.gzip").is_err());
        assert!(layer_compression("application/x-unknown").is_err());
    }
}
