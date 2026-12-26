#include <map>
#include <memory>
#include <string>
#include <vector>
template <typename T, int N> struct Ring { T items[N]; int head; T *first() { return &items[head]; } };
struct Item { std::string name; std::vector<int> sizes; Ring<Item *, 4> *owner; };
namespace shop { enum class Kind { small, large }; struct Order { Kind kind; std::map<std::string, Item> items; std::unique_ptr<Item> extra; }; }
int count(const shop::Order &order, Ring<int, 8> &ring) { ring.head = (int)order.items.size(); return ring.head + (order.kind == shop::Kind::large); }
std::vector<Item> make(int n, std::shared_ptr<shop::Order> order) { std::vector<Item> v; for (int i = 0; i < n; i++) v.push_back(Item{std::to_string(i), {i, 2 * i}, nullptr}); order->items["a"] = v.empty() ? Item{} : v[0]; return v; }
int main() { auto order = std::make_shared<shop::Order>(); Ring<int, 8> ring{}; auto v = make(3, order); return count(*order, ring) + (int)v.size() + *ring.first(); }
