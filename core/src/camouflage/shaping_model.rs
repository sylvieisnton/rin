#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShapeModel {
    pub name: &'static str,
    pub version: u16,
}

pub const DEFAULT_SHAPE_MODEL: ShapeModel = ShapeModel {
    name: "rin-shape",
    version: 1,
};
