//! Reciprocal rank fusion: hybrid ranking from several ranked lists.
//!
//! An item's score is `Σ 1 / (K + rank)` over the lists it appears in
//! (ranks from 1). It needs no score calibration between BM25 and vector
//! distances, which are not comparable.

/// The usual constant.
pub const K: f32 = 60.0;

/// Fuses ranked lists (best first) into one, best first; ties go to the
/// item first seen in the earlier list.
pub fn fuse<T: Clone + Eq + std::hash::Hash>(lists: &[Vec<T>]) -> Vec<(T, f32)> {
    let mut scores: std::collections::HashMap<T, (f32, usize)> = std::collections::HashMap::new();
    let mut seen = 0usize;
    for list in lists {
        for (rank, item) in list.iter().enumerate() {
            let e = scores.entry(item.clone()).or_insert_with(|| {
                seen += 1;
                (0.0, seen)
            });
            e.0 += 1.0 / (K + rank as f32 + 1.0);
        }
    }
    let mut out: Vec<(T, f32, usize)> = scores.into_iter().map(|(t, (s, o))| (t, s, o)).collect();
    out.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.2.cmp(&b.2)));
    out.into_iter().map(|(t, s, _)| (t, s)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn items_in_both_lists_rise() {
        let f = fuse(&[vec!["a", "b", "c"], vec!["c", "d", "b"]]);
        let order: Vec<&str> = f.iter().map(|x| x.0).collect();
        assert_eq!(order, ["c", "b", "a", "d"]);
    }
}
