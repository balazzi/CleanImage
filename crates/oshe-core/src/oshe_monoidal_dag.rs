//! Symmetric Monoidal Category (SysOp, ⊗, I) Parallel Pipeline DAG Executor

#[derive(Clone, Debug)]
pub struct MonoidalMorphism {
    pub id: &'static str,
    pub cost_units: u32,
    pub dependencies: Vec<usize>,
}

#[derive(Clone, Debug, Default)]
pub struct MonoidalDagExecutor {
    pub morphisms: Vec<MonoidalMorphism>,
}

impl MonoidalDagExecutor {
    pub fn new() -> Self {
        Self {
            morphisms: Vec::new(),
        }
    }

    pub fn add_morphism(&mut self, id: &'static str, cost_units: u32, dependencies: Vec<usize>) -> usize {
        let idx = self.morphisms.len();
        self.morphisms.push(MonoidalMorphism {
            id,
            cost_units,
            dependencies,
        });
        idx
    }

    /// Computes deadlock-free topological execution waves (Kahn's algorithm)
    /// Returns Err if a dependency cycle violates monoidal coherence.
    pub fn compile_execution_waves(&self) -> Result<Vec<Vec<&'static str>>, &'static str> {
        let n = self.morphisms.len();
        let mut indegree = vec![0usize; n];
        let mut dependents = vec![Vec::<usize>::new(); n];

        for (i, m) in self.morphisms.iter().enumerate() {
            for &dep in &m.dependencies {
                if dep >= n {
                    return Err("INVALID_MORPHISM_DEPENDENCY");
                }
                indegree[i] += 1;
                dependents[dep].push(i);
            }
        }

        let mut waves: Vec<Vec<&'static str>> = Vec::new();
        let mut scheduled = 0usize;
        let mut ready: Vec<usize> = (0..n).filter(|&i| indegree[i] == 0).collect();

        while !ready.is_empty() {
            let mut next_ready = Vec::new();
            let mut wave_names = Vec::with_capacity(ready.len());
            for node in ready {
                scheduled += 1;
                wave_names.push(self.morphisms[node].id);
                for &child in &dependents[node] {
                    indegree[child] -= 1;
                    if indegree[child] == 0 {
                        next_ready.push(child);
                    }
                }
            }
            waves.push(wave_names);
            ready = next_ready;
        }

        if scheduled != n {
            return Err("MONOIDAL_COHERENCE_CYCLE_DETECTED");
        }
        Ok(waves)
    }
}
