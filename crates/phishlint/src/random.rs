//! Tells names typed by a machine from names chosen by a person.

/// How rare each letter is after another, from `tools/letter_pairs.py`.
static PAIRS: &[u8; 27 * 27] = include_bytes!("letter_pairs.bin");
/// Average rarity of a name whose letters rarely follow each other in real names.
/// People's names in some languages come close, as in `wojciech-szczepanski`, so
/// names with fewer than three parts need to be rarer still.
const UNLIKELY: usize = 74;
const UNLIKELY_SHORT: usize = 84;
/// Shorter names are often abbreviations.
const MIN_LETTERS: usize = 12;

/// Whether a name looks randomly generated, as in `4wpv-l5h-93tr`.
pub(crate) fn looks_random(label: &str) -> bool {
    !label.starts_with("xn--") && (many_odd_parts(label) || scrambled(label) || unlikely_letters(label))
}

/// Two or more parts that mix letters with digits or are long numbers.
fn many_odd_parts(label: &str) -> bool {
    let odd = label.split('-').filter(|part| {
        let digits = part.bytes().filter(u8::is_ascii_digit).count();
        let mixed = part.len() >= 3 && digits > 0 && digits < part.len();
        mixed || (digits == part.len() && digits >= 6)
    });
    odd.count() >= 2
}

/// One part that keeps switching between letters and digits, as in `1z42z41aa`.
fn scrambled(label: &str) -> bool {
    let switches = label
        .as_bytes()
        .windows(2)
        .filter(|w| w[0].is_ascii_digit() != w[1].is_ascii_digit())
        .count();
    label.len() >= 7 && !label.contains('-') && switches >= 4
}

/// Letters in an order that real names rarely have, as in `jhqcousvsw-xzhanrnss-jznfsgaf`.
fn unlikely_letters(label: &str) -> bool {
    if label.bytes().filter(u8::is_ascii_alphabetic).count() < MIN_LETTERS {
        return false;
    }
    let (mut before, mut total, mut pairs) = (0, 0, 0);
    for byte in label.bytes().chain(std::iter::once(b' ')) {
        let code = if byte.is_ascii_lowercase() {
            usize::from(byte - b'a') + 1
        } else {
            0
        };
        if (before, code) != (0, 0) {
            total += usize::from(PAIRS[before * 27 + code]);
            pairs += 1;
        }
        before = code;
    }
    let limit = if label.matches('-').count() >= 2 {
        UNLIKELY
    } else {
        UNLIKELY_SHORT
    };
    total > limit * pairs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn separates_random_names_from_chosen_ones() {
        for name in [
            "4wpv-l5h-93tr",
            "1z42z41aa",
            "7w4859834yiejf89738r93",
            "jhqcousvsw-xzhanrnss-jznfsgaf",
            "wfxmqsihfgmpqz",
        ] {
            assert!(looks_random(name), "{name}");
        }
        for name in [
            "my-app-v2",
            "our-school-garden",
            "weather-dashboard-2024",
            "strengths-workshop",
            "addis-ababa-restaurants",
            "blue-sky-photography",
            "mp3to4",
            "krankenversicherung-vergleich",
            "wojciech-szczepanski",
            "hajdu-zsuzsanna",
            "xuzhiqiang-blog",
            "oleksandr-khmelnytskyi",
            "nguyen-phuong-thao",
            "ximena-xochitl-vazquez",
            "tsegaye-gebremedhin",
            "html5css3",
            "xn--80ak6aa92e",
            "",
        ] {
            assert!(!looks_random(name), "{name}");
        }
    }
}
