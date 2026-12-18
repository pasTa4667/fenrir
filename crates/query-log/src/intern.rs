//! Reference-counted IDs; ring and pending batch each own a reference.
use std::{collections::HashMap, hash::Hash};
pub(crate) struct Table<T> {
    index: HashMap<T, u32>,
    slots: Vec<Option<(T, u32, usize)>>,
    free: Vec<u32>,
    cap: usize,
    bytes: usize,
    byte_cap: usize,
}
impl<T: Eq + Hash + Clone> Table<T> {
    pub fn new(cap: usize, byte_cap: usize) -> Self {
        Self {
            index: HashMap::new(),
            slots: Vec::new(),
            free: Vec::new(),
            cap,
            bytes: 0,
            byte_cap,
        }
    }
    pub fn acquire(&mut self, key: T, bytes: usize) -> Option<u32> {
        if let Some(&id) = self.index.get(&key) {
            self.retain(id);
            return Some(id);
        }
        if self.index.len() >= self.cap || self.bytes.saturating_add(bytes) > self.byte_cap {
            return None;
        }
        let id = match self.free.pop() {
            Some(id) => id,
            None => {
                let id = u32::try_from(self.slots.len()).ok()?;
                self.slots.push(None);
                id
            }
        };
        *self.slots.get_mut(id as usize)? = Some((key.clone(), 1, bytes));
        self.index.insert(key, id);
        self.bytes += bytes;
        Some(id)
    }
    pub fn retain(&mut self, id: u32) {
        if let Some(Some((_, refs, _))) = self.slots.get_mut(id as usize) {
            *refs += 1;
        }
    }
    pub fn release(&mut self, id: u32) {
        if let Some(slot) = self.slots.get_mut(id as usize)
            && let Some((key, refs, bytes)) = slot
        {
            if *refs > 1 {
                *refs -= 1;
            } else {
                self.index.remove(key);
                self.bytes -= *bytes;
                *slot = None;
                self.free.push(id);
            }
        }
    }
    pub fn get(&self, id: u32) -> Option<&T> {
        self.slots.get(id as usize)?.as_ref().map(|x| &x.0)
    }
    pub fn len(&self) -> usize {
        self.index.len()
    }
}
