//! The only part of Mutiny that talks to Docker.
//!
//! Everything created here is labelled with the run that made it, and cleanup only ever selects by
//! that label.

use std::io::ErrorKind;
use std::path::{Path, absolute};
use std::process::{Output, Stdio};
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use tokio::process::{Child, Command};
use tokio::sync::RwLock;
use uuid::Uuid;

/// Pinned so that every drill runs exactly the same Postgres.
pub const IMAGE: &str =
    "postgres:17-bookworm@sha256:b05ed042e6779f57c6a9b67eb475035c254a7ac8b6dfb1280491aa5bd83da3b8";

const LABEL: &str = "io.github.omarzairi.mutiny=1";
const RUN_LABEL: &str = "io.github.omarzairi.mutiny.run";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Volume {
    name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Container {
    name: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    ReadOnly,
    ReadWrite,
}

/// How to start a container. The default joins no network and publishes nothing.
#[derive(Default)]
pub struct ContainerSpec<'a> {
    pub role: &'a str,
    pub volumes: Vec<(&'a Volume, &'a str, Access)>,
    /// Passed through the environment of the docker command, so values never show in its arguments.
    pub env: Vec<(&'a str, &'a str)>,
    pub entrypoint: Option<&'a str>,
    pub args: Vec<&'a str>,
    pub user: Option<&'a str>,
    /// Reachable from this machine on a random port.
    pub publish: bool,
    /// Can talk to the other containers of this run.
    pub network: bool,
    /// Lets connections through [`Harbor::tunnel`] end safely. Without it, Postgres is the first process in
    /// the container, inherits what a closed tunnel leaves behind, and restarts because it seems to have
    /// crashed.
    pub tunnels: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status {
    pub running: bool,
    pub exit_code: i32,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Cleaned {
    pub containers: usize,
    pub volumes: usize,
    pub networks: usize,
}

/// One drill's corner of Docker.
#[derive(Clone)]
pub struct Harbor {
    run: String,
    /// Docker commands hold this for reading and cleanup takes it for writing, so cleanup waits for a
    /// container that is still being created instead of missing it.
    gate: Arc<RwLock<()>>,
}

impl Harbor {
    pub async fn open() -> Result<Self> {
        let system = docker(&["version", "--format", "{{.Server.Os}}"], &[]).await?;
        if system != "linux" {
            bail!("Mutiny needs Linux containers, but Docker is set to {system} containers.");
        }
        let run = Uuid::new_v4().simple().to_string()[..8].to_string();
        Ok(Self {
            run,
            gate: Arc::default(),
        })
    }

    pub fn run_id(&self) -> &str {
        &self.run
    }

    pub async fn has_image(&self) -> bool {
        self.docker(&["image", "inspect", IMAGE]).await.is_ok()
    }

    pub async fn pull_image(&self) -> Result<()> {
        self.docker(&["pull", "-q", IMAGE]).await.map(drop)
    }

    pub async fn network(&self) -> Result<()> {
        let run = self.run_label();
        let name = self.name("net");
        self.docker(&["network", "create", "--label", LABEL, "--label", &run, &name])
            .await
            .map(drop)
    }

    pub async fn volume(&self, role: &str) -> Result<Volume> {
        let run = self.run_label();
        let name = self.name(role);
        self.docker(&["volume", "create", "--label", LABEL, "--label", &run, &name])
            .await?;
        Ok(Volume { name })
    }

    pub async fn start(&self, spec: ContainerSpec<'_>) -> Result<Container> {
        let name = self.name(spec.role);
        self.run_container(&spec, "-d").await?;
        Ok(Container { name })
    }

    /// Runs a container to the end and returns what it printed.
    pub async fn run_once(&self, spec: ContainerSpec<'_>) -> Result<String> {
        self.run_container(&spec, "--rm").await
    }

    pub async fn exec(&self, container: &Container, user: &str, command: &[&str]) -> Result<String> {
        let mut args = vec!["exec", "-u", user, &container.name];
        args.extend(command);
        self.docker(&args).await
    }

    /// Starts a command inside the container and leaves it running.
    pub async fn exec_detached(&self, container: &Container, user: &str, command: &[&str]) -> Result<()> {
        let mut args = vec!["exec", "-d", "-u", user, &container.name];
        args.extend(command);
        self.docker(&args).await.map(drop)
    }

    /// Copies a file from this machine into the container, which is the only way in. It is never mounted.
    pub async fn copy_in(&self, container: &Container, file: &Path, inside: &str) -> Result<()> {
        let file = absolute(file)?;
        let file = file.to_str().context("the file's path is not valid text")?;
        let target = format!("{}:{inside}", container.name);
        self.docker(&["cp", "-L", file, &target]).await.map(drop)
    }

    /// Opens a connection to Postgres in a container that has no network. It travels through docker
    /// itself, over the returned process's input and output.
    pub fn tunnel(&self, container: &Container) -> Result<Child> {
        const RELAY: &str = "exec 3<>/dev/tcp/127.0.0.1/5432 4<&0; cat <&4 >&3 & cat <&3; kill $!";
        command(&["exec", "-i", &container.name, "bash", "-c", RELAY], &[])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|error| explain_missing(&error))
    }

    /// Asks Postgres to shut down cleanly, which also flushes the change log to its receiver.
    pub async fn stop(&self, container: &Container) -> Result<()> {
        self.docker(&["stop", "-t", "10", &container.name])
            .await
            .map(drop)
    }

    pub async fn kill(&self, container: &Container) -> Result<()> {
        self.docker(&["kill", &container.name]).await.map(drop)
    }

    pub async fn status(&self, container: &Container) -> Result<Status> {
        let format = "{{.State.Running}} {{.State.ExitCode}}";
        let text = self.docker(&["inspect", "-f", format, &container.name]).await?;
        let (running, code) = text.split_once(' ').context("docker inspect gave no status")?;
        Ok(Status {
            running: running == "true",
            exit_code: code.parse()?,
        })
    }

    /// Everything the container printed, including errors.
    pub async fn logs(&self, container: &Container) -> Result<String> {
        let output = self.gated(&["logs", &container.name], &[]).await?;
        let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
        text.push_str(&String::from_utf8_lossy(&output.stderr));
        Ok(text)
    }

    pub async fn port(&self, container: &Container) -> Result<u16> {
        let text = self.docker(&["port", &container.name, "5432/tcp"]).await?;
        let port = text.lines().next().and_then(|line| line.rsplit(':').next());
        port.and_then(|port| port.parse().ok())
            .with_context(|| format!("no published port in {text:?}"))
    }

    /// Removes everything this run created.
    pub async fn sink(&self) -> Result<()> {
        let _wait_for_running_commands = self.gate.write().await;
        remove_labelled(&self.run_label()).await.map(drop)
    }

    /// The name other containers of this run use to reach this one.
    pub fn name(&self, role: &str) -> String {
        format!("mutiny-{}-{role}", self.run)
    }

    fn run_label(&self) -> String {
        format!("{RUN_LABEL}={}", self.run)
    }

    async fn run_container(&self, spec: &ContainerSpec<'_>, mode: &str) -> Result<String> {
        let args = run_args(&self.run, spec, mode);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        succeed(&args, self.gated(&args, &spec.env).await?)
    }

    async fn docker(&self, args: &[&str]) -> Result<String> {
        succeed(args, self.gated(args, &[]).await?)
    }

    /// Runs in its own task, so an interrupted drill still lets the command finish before cleanup.
    async fn gated(&self, args: &[&str], env: &[(&str, &str)]) -> Result<Output> {
        let guard = self.gate.clone().read_owned().await;
        let mut command = command(args, env);
        let task = tokio::spawn(async move {
            let output = command.output().await;
            drop(guard);
            output
        });
        task.await?.map_err(|error| explain_missing(&error))
    }
}

/// Removes everything any run left behind.
pub async fn clean() -> Result<Cleaned> {
    remove_labelled(LABEL).await
}

async fn remove_labelled(label: &str) -> Result<Cleaned> {
    let filter = format!("label={label}");
    let list = async |args: &[&str]| -> Result<Vec<String>> {
        let args = [args, &["-q", "--filter", &filter]].concat();
        Ok(docker(&args, &[]).await?.lines().map(str::to_string).collect())
    };
    let containers = list(&["ps", "-a"]).await?;
    let volumes = list(&["volume", "ls"]).await?;
    let networks = list(&["network", "ls"]).await?;
    for args in removals(&containers, &volumes, &networks) {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        docker(&args, &[]).await?;
    }
    Ok(Cleaned {
        containers: containers.len(),
        volumes: volumes.len(),
        networks: networks.len(),
    })
}

/// The docker commands that remove exactly these items, containers first because they hold the rest.
pub fn removals(containers: &[String], volumes: &[String], networks: &[String]) -> Vec<Vec<String>> {
    let groups: [(&[&str], &[String]); 3] = [
        (&["rm", "-f", "-v"], containers),
        (&["volume", "rm"], volumes),
        (&["network", "rm"], networks),
    ];
    let filled = groups.into_iter().filter(|(_, items)| !items.is_empty());
    filled
        .map(|(action, items)| {
            action
                .iter()
                .map(|word| word.to_string())
                .chain(items.iter().cloned())
                .collect()
        })
        .collect()
}

fn run_args(run: &str, spec: &ContainerSpec<'_>, mode: &str) -> Vec<String> {
    let mut args: Vec<String> = Vec::new();
    let mut add = |words: &[&str]| args.extend(words.iter().map(|word| word.to_string()));
    add(&["run", mode, "--name", &format!("mutiny-{run}-{}", spec.role)]);
    add(&["--label", LABEL, "--label", &format!("{RUN_LABEL}={run}")]);
    let network = if spec.network {
        format!("mutiny-{run}-net")
    } else {
        "none".into()
    };
    add(&["--network", &network]);
    for (volume, path, access) in &spec.volumes {
        let suffix = if *access == Access::ReadOnly { ":ro" } else { "" };
        add(&["-v", &format!("{}:{path}{suffix}", volume.name)]);
    }
    for (name, _) in &spec.env {
        add(&["-e", name]);
    }
    if spec.tunnels {
        add(&["--init"]);
    }
    if spec.publish {
        add(&["-p", "127.0.0.1::5432"]);
    }
    if let Some(user) = spec.user {
        add(&["--user", user]);
    }
    if let Some(entrypoint) = spec.entrypoint {
        add(&["--entrypoint", entrypoint]);
    }
    add(&[IMAGE]);
    add(&spec.args);
    args
}

fn command(args: &[&str], env: &[(&str, &str)]) -> Command {
    let mut command = Command::new("docker");
    command.args(args).envs(env.iter().copied());
    // Ctrl+C should reach Mutiny only, so a command in progress still finishes before cleanup.
    #[cfg(windows)]
    command.creation_flags(0x0000_0200); // CREATE_NEW_PROCESS_GROUP
    #[cfg(unix)]
    command.process_group(0);
    command
}

async fn docker(args: &[&str], env: &[(&str, &str)]) -> Result<String> {
    let output = command(args, env)
        .output()
        .await
        .map_err(|error| explain_missing(&error))?;
    succeed(args, output)
}

fn succeed(args: &[&str], output: Output) -> Result<String> {
    if output.status.success() {
        return Ok(String::from_utf8_lossy(&output.stdout).trim().to_string());
    }
    Err(explain_failure(args[0], &String::from_utf8_lossy(&output.stderr)))
}

fn explain_missing(error: &std::io::Error) -> anyhow::Error {
    if error.kind() == ErrorKind::NotFound {
        anyhow!("Docker was not found. Install it and try again.")
    } else {
        anyhow!("Docker could not be started: {error}")
    }
}

fn explain_failure(action: &str, stderr: &str) -> anyhow::Error {
    let not_running = [
        "Cannot connect to the Docker daemon",
        "failed to connect to the docker API",
        "error during connect",
        "docker_engine",
    ];
    if not_running.iter().any(|text| stderr.contains(text)) {
        anyhow!("Docker is installed but not running. Start it and try again.")
    } else {
        anyhow!("docker {action} failed: {}", stderr.trim())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| item.to_string()).collect()
    }

    #[test]
    fn removals_never_run_without_a_target() {
        assert!(removals(&[], &[], &[]).is_empty());
        assert_eq!(
            removals(&strings(&["c1", "c2"]), &strings(&["v1"]), &strings(&["n1"])),
            [
                strings(&["rm", "-f", "-v", "c1", "c2"]),
                strings(&["volume", "rm", "v1"]),
                strings(&["network", "rm", "n1"]),
            ]
        );
    }

    #[test]
    fn containers_are_labelled_local_and_never_see_host_folders() {
        let volume = Volume {
            name: "mutiny-abc-db".into(),
        };
        let args = run_args(
            "abc",
            &ContainerSpec {
                role: "db",
                volumes: vec![(&volume, "/data", Access::ReadOnly)],
                env: vec![("PGPASSWORD", "secret")],
                publish: true,
                ..ContainerSpec::default()
            },
            "-d",
        );
        let text = args.join(" ");
        assert!(text.starts_with("run -d --name mutiny-abc-db --label io.github.omarzairi.mutiny=1 --label io.github.omarzairi.mutiny.run=abc "));
        assert!(text.contains(" -v mutiny-abc-db:/data:ro "));
        assert!(text.contains(" -p 127.0.0.1::5432 "));
        assert!(text.contains(" -e PGPASSWORD "));
        assert!(!text.contains("secret"));
        assert!(text.ends_with(IMAGE));

        let isolated = run_args(
            "abc",
            &ContainerSpec {
                role: "look",
                ..ContainerSpec::default()
            },
            "--rm",
        );
        let isolated = isolated.join(" ");
        assert!(isolated.contains(" --network none ") && !isolated.contains(" -p "));
    }

    #[test]
    fn docker_problems_are_explained_in_plain_words() {
        for stderr in [
            "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?",
            "error during connect: open //./pipe/docker_engine: The system cannot find the file specified.",
            "failed to connect to the docker API at npipe:////./pipe/dockerDesktopLinuxEngine; check if the path is correct",
        ] {
            let message = explain_failure("version", stderr).to_string();
            assert_eq!(
                message,
                "Docker is installed but not running. Start it and try again."
            );
        }
        let missing = explain_missing(&std::io::Error::from(ErrorKind::NotFound)).to_string();
        assert_eq!(missing, "Docker was not found. Install it and try again.");
        assert_eq!(
            explain_failure("pull", "no space\n").to_string(),
            "docker pull failed: no space"
        );
    }
}
