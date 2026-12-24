use super::*;

#[cfg(test)]
mod tests;

macro_rules! each_distinct {
    ($column:literal, $filtered_rows:literal) => {
        concat!(
            "WITH RECURSIVE each(value) AS (SELECT MIN(",
            $column,
            ") FROM ",
            $filtered_rows,
            " UNION ALL SELECT (SELECT MIN(",
            $column,
            ") FROM ",
            $filtered_rows,
            " AND ",
            $column,
            ">each.value) FROM each WHERE value IS NOT NULL) SELECT value FROM each WHERE value IS NOT NULL"
        )
    };
}
pub(super) use each_distinct;
