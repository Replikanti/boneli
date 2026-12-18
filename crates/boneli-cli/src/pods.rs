//! The agent's job pods in replica pods (ADR-098; ADR-102, D6): each job of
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
    Broker, ContainerName, Ids, LayerRef, PreparedId, Replica, ReplicaError, ReplicaPodId, Sandbox,
    SandboxId, WorkspaceBytes,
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

/// `JobPods` over a prepared replica: one `Agent` pod per job.
pub struct ReplicaJobPods {
    pods: Rc<dyn AgentPods>,
    prepared: PreparedId,
    first: ContainerName,
    image_env: Vec<(String, String)>,
    extra: AgentExtra,
    ids: Rc<dyn Ids>,
    /// The open pods, by their sandbox.
    open: RefCell<Vec<(SandboxId, ReplicaPodId)>>,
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
        }
    }

    /// How many pods are open.
    pub fn open_pods(&self) -> usize {
        self.open.borrow().len()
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
            .map_err(|e| e.to_string())?;
        let sandbox = match self.pods.replica().sandbox(&pod) {
            Ok(sandbox) => sandbox,
            Err(e) => {
                let _ = self.pods.replica().close(&pod);
                return Err(e.to_string());
            }
        };
        self.open.borrow_mut().push((sandbox.clone(), pod.clone()));
        let environment = self
            .pods
            .agent_environment(&pod, &self.ids.run_id())
            .map_err(|e| e.to_string())?;
        Ok(JobPod {
            sandbox,
            container: self.first.clone(),
            base_environment: overlay_environment(&self.image_env, environment),
        })
    }

    fn close(&self, sandbox: &SandboxId) -> Result<(), String> {
        let pod = {
            let mut open = self.open.borrow_mut();
            let at = open
                .iter()
                .position(|(s, _)| s == sandbox)
                .ok_or("not a pod of this run")?;
            open.remove(at).1
        };
        self.pods.replica().close(&pod).map_err(|e| e.to_string())
    }
}
