//! The agent's job pods in replica pods (ADR-098; ADR-106, D6): each job of
//! the Claude Code adapter runs in an `Agent` pod of the prepared replica,
//! opened through `ReplicaPods::open_agent` with the binary's layer, the
//! egress broker and the agent's share of the pod beyond `[limits.run]`.
//! Its base environment is the first container's image `Env` with the
//! replica's `[agent] environment` laid over it, rendered with the job's
//! own database copy.

use std::cell::RefCell;
use std::rc::Rc;

use boneli_agent_claude_code::{JobKind, JobPod, JobPods};
use boneli_app::{
    Broker, ContainerName, FaultOrigin, Ids, LayerRef, PreparedId, Replica, ReplicaError,
    ReplicaPodId, Sandbox, SandboxId, WorkspaceBytes,
};
use boneli_data_postgres::PostgresData;
use boneli_oci::OciImageStore;
use boneli_replica_toml::{AgentExtra, ReplicaPods, overlay_environment};

/// The replica adapter as an agent job needs it: the port, the agent's
/// open and its environment (ADR-098, D2 to D4). A trait so `boneli run`
/// is tested on `boneli-memory`.
pub trait AgentPods {
    /// The `Replica` port.
    fn replica(&self) -> &dyn Replica;
    /// As `ReplicaPods::open_agent`.
    fn open_agent(
        &self,
        prepared: &PreparedId,
        workspace: &WorkspaceBytes,
        brokers: Vec<Broker>,
        layers: Vec<LayerRef>,
        extra: AgentExtra,
    ) -> Result<ReplicaPodId, ReplicaError>;
    /// As `ReplicaPods::agent_environment`.
    fn agent_environment(
        &self,
        pod: &ReplicaPodId,
        run: &boneli_domain::RunId,
    ) -> Result<Vec<(String, String)>, ReplicaError>;
}

/// The replica adapter of this program: over the image store, the selected
/// sandbox and `boneli-data-postgres` on the same sandbox.
pub type Replicas = ReplicaPods<OciImageStore, dyn Sandbox, PostgresData<dyn Sandbox>>;

impl AgentPods for Replicas {
    fn replica(&self) -> &dyn Replica {
        self
    }

    fn open_agent(
        &self,
        prepared: &PreparedId,
        workspace: &WorkspaceBytes,
        brokers: Vec<Broker>,
        layers: Vec<LayerRef>,
        extra: AgentExtra,
    ) -> Result<ReplicaPodId, ReplicaError> {
        ReplicaPods::open_agent(self, prepared, workspace, brokers, layers, extra)
    }

    fn agent_environment(
        &self,
        pod: &ReplicaPodId,
        run: &boneli_domain::RunId,
    ) -> Result<Vec<(String, String)>, ReplicaError> {
        ReplicaPods::agent_environment(self, pod, run)
    }
}

/// `JobPods` over a prepared replica: one `Agent` pod per job. A pod whose
/// open fails after it was made is closed before the error returns; the
/// first such failure is kept with its origin, since the adapter hands the
/// run only its text (ADR-087), and [`ReplicaJobPods::close_left`] closes
/// whatever the adapter left open, so the job's egress session never ends
/// under a pod.
pub struct ReplicaJobPods {
    pods: Rc<dyn AgentPods>,
    prepared: PreparedId,
    first: ContainerName,
    image_env: Vec<(String, String)>,
    extra: AgentExtra,
    ids: Rc<dyn Ids>,
    /// The open pods, by their sandbox.
    open: RefCell<Vec<(SandboxId, ReplicaPodId)>>,
    /// The first failed open: whose it was and what happened.
    failed: RefCell<Option<(FaultOrigin, String)>>,
}

/// What [`ReplicaJobPods::close_left`] found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Left {
    /// How many pods the adapter had left open.
    pub pods: usize,
    /// Each close that failed; its pod stays counted by
    /// [`ReplicaJobPods::open_pods`].
    pub problems: Vec<String>,
}

impl ReplicaJobPods {
    /// Pods of `prepared`, whose first container is `first` with the image
    /// `Env` `image_env`; each job's copy is named by an id of `ids`.
    pub fn new(
        pods: Rc<dyn AgentPods>,
        prepared: PreparedId,
        first: ContainerName,
        image_env: Vec<(String, String)>,
        extra: AgentExtra,
        ids: Rc<dyn Ids>,
    ) -> ReplicaJobPods {
        ReplicaJobPods {
            pods,
            prepared,
            first,
            image_env,
            extra,
            ids,
            open: RefCell::new(Vec::new()),
            failed: RefCell::new(None),
        }
    }

    /// How many pods are open.
    pub fn open_pods(&self) -> usize {
        self.open.borrow().len()
    }

    /// The first open that failed, with its origin.
    pub fn open_failure(&self) -> Option<(FaultOrigin, String)> {
        self.failed.borrow().clone()
    }

    /// Closes every pod still open, each tried whatever the one before
    /// gave.
    pub fn close_left(&self) -> Left {
        let left: Vec<SandboxId> = self.open.borrow().iter().map(|(s, _)| s.clone()).collect();
        let mut problems = Vec::new();
        for sandbox in &left {
            if let Err(e) = JobPods::close(self, sandbox) {
                problems.push(e);
            }
        }
        Left {
            pods: left.len(),
            problems,
        }
    }

    /// Keeps `error` as the open's failure, unless one is kept already, and
    /// gives its text.
    fn note(&self, error: &ReplicaError, more: Option<String>) -> String {
        let mut text = error.to_string();
        if let Some(more) = more {
            text.push_str(&format!("; closing its pod: {more}"));
        }
        self.failed
            .borrow_mut()
            .get_or_insert_with(|| (error.origin(), text.clone()));
        text
    }
}

impl JobPods for ReplicaJobPods {
    fn open(
        &self,
        _job: JobKind,
        workspace: WorkspaceBytes,
        layers: &[LayerRef],
        egress: Broker,
    ) -> Result<JobPod, String> {
        let pod = self
            .pods
            .open_agent(
                &self.prepared,
                &workspace,
                vec![egress],
                layers.to_vec(),
                self.extra,
            )
            .map_err(|e| self.note(&e, None))?;
        let sandbox = match self.pods.replica().sandbox(&pod) {
            Ok(sandbox) => sandbox,
            Err(e) => {
                let closed = self.pods.replica().close(&pod).err().map(|c| c.to_string());
                return Err(self.note(&e, closed));
            }
        };
        self.open.borrow_mut().push((sandbox.clone(), pod.clone()));
        let environment = match self.pods.agent_environment(&pod, &self.ids.run_id()) {
            Ok(environment) => environment,
            Err(e) => {
                // Its services run and it holds the prepared layer: closed
                // here, since the adapter never got its sandbox.
                let closed = JobPods::close(self, &sandbox).err();
                return Err(self.note(&e, closed));
            }
        };
        Ok(JobPod {
            sandbox,
            container: self.first.clone(),
            base_environment: overlay_environment(&self.image_env, environment),
        })
    }

    fn close(&self, sandbox: &SandboxId) -> Result<(), String> {
        let pod = {
            let open = self.open.borrow();
            let (_, pod) = open
                .iter()
                .find(|(s, _)| s == sandbox)
                .ok_or("not a pod of this run")?;
            pod.clone()
        };
        // Counted as open until its close succeeds, so a pod whose close
        // failed is still named at the end of the job.
        self.pods.replica().close(&pod).map_err(|e| e.to_string())?;
        self.open.borrow_mut().retain(|(s, _)| s != sandbox);
        Ok(())
    }
}

/// The replica adapter behind an `Arc`, as `boneli debug` shares one with
/// its verifier (ADR-114, D4).
impl<T: AgentPods + ?Sized> AgentPods for std::sync::Arc<T> {
    fn replica(&self) -> &dyn Replica {
        (**self).replica()
    }

    fn open_agent(
        &self,
        prepared: &PreparedId,
        workspace: &WorkspaceBytes,
        brokers: Vec<Broker>,
        layers: Vec<LayerRef>,
        extra: AgentExtra,
    ) -> Result<ReplicaPodId, ReplicaError> {
        (**self).open_agent(prepared, workspace, brokers, layers, extra)
    }

    fn agent_environment(
        &self,
        pod: &ReplicaPodId,
        run: &boneli_domain::RunId,
    ) -> Result<Vec<(String, String)>, ReplicaError> {
        (**self).agent_environment(pod, run)
    }
}
