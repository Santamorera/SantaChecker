#![allow(non_upper_case_globals)]
#![allow(non_camel_case_types)]
#![allow(dead_code)]

pub mod core;
pub mod api;
pub mod utils;

fn main() {
    let result = api::santa_api::santa_core_init();
    if result {
        api::santa_api::santa_core_print_banner();
    }
}
