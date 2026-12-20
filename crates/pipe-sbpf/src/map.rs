use crate::limits::{
    NodeSbpfBudget, MAX_MAP_ENTRIES_PER_PROGRAM, MAX_MAP_KEY_BYTES, MAX_MAP_VALUE_BYTES,
};
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

#[derive(Default)]
struct ProgramMapInner {
    entries: HashMap<Vec<u8>, Vec<u8>>,
    lru: VecDeque<Vec<u8>>,
    used_bytes: usize,
}

impl ProgramMapInner {
    fn entry_cost(key_len: usize, val_len: usize) -> usize {
        key_len.saturating_add(val_len).saturating_add(64)
    }

    fn touch(&mut self, key: &[u8]) {
        if let Some(pos) = self.lru.iter().position(|k| k.as_slice() == key) {
            self.lru.remove(pos);
        }
        self.lru.push_back(key.to_vec());
    }

    fn evict_oldest(&mut self, budget: &NodeSbpfBudget) -> bool {
        while let Some(old_key) = self.lru.pop_front() {
            if let Some(old_val) = self.entries.remove(&old_key) {
                let cost = Self::entry_cost(old_key.len(), old_val.len());
                self.used_bytes = self.used_bytes.saturating_sub(cost);
                budget.release_map_bytes(cost);
                return true;
            }
        }
        false
    }
}

/// Bounded, ephemeral, per-program in-memory LRU key-value store.
///
/// Keyed by `scope_key` (typically `"{owner_wallet}:{program_id}"` or `program_id` UUID)
/// so tenants and programs can never read or overwrite each other's state.
pub struct ProgramMapStore {
    budget: NodeSbpfBudget,
    scopes: Mutex<HashMap<String, ProgramMapInner>>,
}

impl ProgramMapStore {
    pub fn new(budget: NodeSbpfBudget) -> Self {
        Self {
            budget,
            scopes: Mutex::new(HashMap::new()),
        }
    }

    pub fn used_bytes(&self) -> usize {
        self.budget.map_used_bytes()
    }

    pub fn get(&self, scope: &str, key: &[u8]) -> Option<Vec<u8>> {
        if key.is_empty() || key.len() > MAX_MAP_KEY_BYTES {
            return None;
        }
        let mut guard = self.scopes.lock().unwrap_or_else(|e| e.into_inner());
        let inner = guard.get_mut(scope)?;
        let val = inner.entries.get(key)?.clone();
        inner.touch(key);
        Some(val)
    }

    /// Returns `true` if inserted/updated, `false` if rejected by size or node-wide ceiling.
    pub fn put(&self, scope: &str, key: &[u8], value: &[u8], max_program_bytes: usize) -> bool {
        if key.is_empty() || key.len() > MAX_MAP_KEY_BYTES || value.len() > MAX_MAP_VALUE_BYTES {
            return false;
        }
        let new_cost = ProgramMapInner::entry_cost(key.len(), value.len());
        if new_cost > max_program_bytes {
            return false;
        }
        let mut guard = self.scopes.lock().unwrap_or_else(|e| e.into_inner());
        let inner = guard.entry(scope.to_owned()).or_default();

        // Remove previous entry for this key first so accounting stays exact.
        if let Some(prev) = inner.entries.remove(key) {
            let old_cost = ProgramMapInner::entry_cost(key.len(), prev.len());
            inner.used_bytes = inner.used_bytes.saturating_sub(old_cost);
            self.budget.release_map_bytes(old_cost);
            if let Some(pos) = inner.lru.iter().position(|k| k.as_slice() == key) {
                inner.lru.remove(pos);
            }
        }

        while inner.used_bytes.saturating_add(new_cost) > max_program_bytes
            || inner.entries.len() >= MAX_MAP_ENTRIES_PER_PROGRAM
        {
            if !inner.evict_oldest(&self.budget) {
                return false;
            }
        }

        if !self.budget.try_reserve_map_bytes(new_cost) {
            // Try evicting from this scope once to free room if possible.
            while !self.budget.try_reserve_map_bytes(new_cost) {
                if !inner.evict_oldest(&self.budget) {
                    return false;
                }
            }
        }

        inner.entries.insert(key.to_vec(), value.to_vec());
        inner.lru.push_back(key.to_vec());
        inner.used_bytes = inner.used_bytes.saturating_add(new_cost);
        true
    }

    pub fn del(&self, scope: &str, key: &[u8]) -> bool {
        if key.is_empty() || key.len() > MAX_MAP_KEY_BYTES {
            return false;
        }
        let mut guard = self.scopes.lock().unwrap_or_else(|e| e.into_inner());
        let Some(inner) = guard.get_mut(scope) else {
            return false;
        };
        let Some(old_val) = inner.entries.remove(key) else {
            return false;
        };
        let cost = ProgramMapInner::entry_cost(key.len(), old_val.len());
        inner.used_bytes = inner.used_bytes.saturating_sub(cost);
        self.budget.release_map_bytes(cost);
        if let Some(pos) = inner.lru.iter().position(|k| k.as_slice() == key) {
            inner.lru.remove(pos);
        }
        if inner.entries.is_empty() {
            guard.remove(scope);
        }
        true
    }

    pub fn drop_scope(&self, scope: &str) {
        let mut guard = self.scopes.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(inner) = guard.remove(scope) {
            self.budget.release_map_bytes(inner.used_bytes);
        }
    }
}
