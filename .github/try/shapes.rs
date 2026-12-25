use std::collections::HashMap;
#[derive(Debug, Clone)]
enum Shape { Dot, Circle { r: f64 }, Box(u32, u32), Named(String) }
struct Pair<T> { a: T, b: T }
trait Area { fn area(&self) -> f64; }
impl Area for Shape { fn area(&self) -> f64 { match self { Shape::Dot => 0.0, Shape::Circle { r } => 3.14 * r * r, Shape::Box(w, h) => (*w as f64) * (*h as f64), Shape::Named(s) => s.len() as f64 } } }
fn total(items: &[Shape]) -> f64 { items.iter().map(|s| s.area()).sum() }
fn main() {
    let items = vec![Shape::Dot, Shape::Circle { r: 2.0 }, Shape::Box(3, 4), Shape::Named("größe".into())];
    let mut seen: HashMap<String, usize> = HashMap::new();
    for i in &items { *seen.entry(format!("{:?}", i)).or_insert(0) += 1; }
    let p = Pair { a: seen.len(), b: items.len() };
    println!("{} {} {}", total(&items), p.a, p.b);
}
