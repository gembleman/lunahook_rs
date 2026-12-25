use super::*;
use std::collections::HashMap;

fn reader(memory: HashMap<usize, u32>) -> impl Fn(usize) -> Option<u32> {
    move |addr| memory.get(&addr).copied()
}

fn insert_node(memory: &mut HashMap<usize, u32>, node: usize, next: usize, handler: u32) {
    memory.insert(node, next as u32);
    memory.insert(node + 4, handler);
}

#[test]
fn zero_n_is_always_none() {
    let mut memory = HashMap::new();
    insert_node(&mut memory, 0x1000, CHAIN_END, 0x9001);
    let read = reader(memory);
    assert_eq!(
        select_seh_game_node(0x1000, (0x5000, 0x6000), 0, read),
        None
    );
}

#[test]
fn no_own_module_nodes_picks_nth_in_order() {
    let mut memory = HashMap::new();
    insert_node(&mut memory, 0x1000, 0x2000, 0x9001);
    insert_node(&mut memory, 0x2000, 0x3000, 0x9002);
    insert_node(&mut memory, 0x3000, CHAIN_END, 0x9003);
    let own_module = (0x5000, 0x6000);
    let read = reader(memory.clone());
    assert_eq!(
        select_seh_game_node(0x1000, own_module, 1, reader(memory.clone())),
        Some(SehNode {
            node: 0x1000,
            handler: 0x9001
        })
    );
    assert_eq!(
        select_seh_game_node(0x1000, own_module, 3, reader(memory.clone())),
        Some(SehNode {
            node: 0x3000,
            handler: 0x9003
        })
    );
    assert_eq!(select_seh_game_node(0x1000, own_module, 4, read), None);
}

#[test]
fn skips_handlers_inside_own_module_range() {
    let mut memory = HashMap::new();
    insert_node(&mut memory, 0x1000, 0x2000, 0x5050);
    insert_node(&mut memory, 0x2000, 0x3000, 0x9002);
    insert_node(&mut memory, 0x3000, 0x4000, 0x5060);
    insert_node(&mut memory, 0x4000, CHAIN_END, 0x9004);
    let own_module = (0x5000, 0x6000);

    assert_eq!(
        select_seh_game_node(0x1000, own_module, 1, reader(memory.clone())),
        Some(SehNode {
            node: 0x2000,
            handler: 0x9002
        })
    );
    assert_eq!(
        select_seh_game_node(0x1000, own_module, 2, reader(memory.clone())),
        Some(SehNode {
            node: 0x4000,
            handler: 0x9004
        })
    );
    assert_eq!(
        select_seh_game_node(0x1000, own_module, 3, reader(memory)),
        None
    );
}

#[test]
fn stops_at_chain_end_sentinel_before_reaching_n() {
    let mut memory = HashMap::new();
    insert_node(&mut memory, 0x1000, CHAIN_END, 0x9001);
    let read = reader(memory);
    assert_eq!(
        select_seh_game_node(0x1000, (0x5000, 0x6000), 2, read),
        None
    );
}

#[test]
fn stops_when_read_fails_mid_chain() {
    let mut memory = HashMap::new();
    insert_node(&mut memory, 0x1000, 0x2000, 0x9001);
    let own_module = (0x5000, 0x6000);
    assert_eq!(
        select_seh_game_node(0x1000, own_module, 1, reader(memory.clone())),
        Some(SehNode {
            node: 0x1000,
            handler: 0x9001
        })
    );
    assert_eq!(
        select_seh_game_node(0x1000, own_module, 2, reader(memory)),
        None
    );
}

#[test]
fn caps_traversal_at_max_chain_len_on_a_cycle() {
    let mut memory = HashMap::new();
    insert_node(&mut memory, 0x1000, 0x2000, 0x9001);
    insert_node(&mut memory, 0x2000, 0x3000, 0x9002);
    insert_node(&mut memory, 0x3000, 0x4000, 0x9003);
    insert_node(&mut memory, 0x4000, 0x1000, 0x9004);
    let own_module = (0x5000, 0x6000);

    assert_eq!(
        select_seh_game_node(0x1000, own_module, MAX_CHAIN_LEN, reader(memory.clone())),
        Some(SehNode {
            node: 0x4000,
            handler: 0x9004
        })
    );
    assert_eq!(
        select_seh_game_node(0x1000, own_module, MAX_CHAIN_LEN + 1, reader(memory)),
        None
    );
}

#[test]
fn select_live_seh_game_node_does_not_crash() {
    let _ = select_live_seh_game_node(1);
    let _ = select_live_seh_game_node(4);
}

#[test]
fn own_module_range_contains_its_own_function_address() {
    let (base, end) = own_module_range().expect("own_module_range should resolve this binary");
    let self_address = own_module_range as *const () as usize;
    assert!(
        self_address >= base && self_address < end,
        "own_module_range() = ({base:#x}, {end:#x}) does not contain {self_address:#x}"
    );
}
