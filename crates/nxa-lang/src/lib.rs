pub mod eval;
pub mod parser;
pub mod spec;

pub use eval::{eval_query, filter_flows, QueryOutput};
pub use parser::{parse_pipeline, CmpOp, Pipeline, SortKey, Source, Stage};
pub use spec::{gbnf_grammar, spec_text};
