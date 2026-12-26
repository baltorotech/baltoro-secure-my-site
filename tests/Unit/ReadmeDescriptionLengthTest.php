<?php
namespace SWPH\Tests\Unit;

use SWPH\Tests\TestCase;

/**
 * WordPress.org caps a plugin's Description at 2,500 words, and it FOLDS every
 * section it does not recognise into the Description, counting them together.
 * For us the folded sections are Privacy, External services and Credits, so the
 * Description on its own being short is not enough: Description + those three
 * must stay under 2,500 words. When the total goes over, WordPress.org silently
 * truncates the live listing (cutting mid-"External services" and dropping the
 * Credits/CVE attribution) and shows the author an import warning on every
 * release. This test keeps the combined total under a limit with a clear margin
 * so the warning cannot creep back. (1.3.0 release investigation.)
 */
class ReadmeDescriptionLengthTest extends TestCase {

	/**
	 * Sections WordPress.org keeps as their own section. Anything else (for us
	 * Privacy, External services, Credits) is folded into the Description and
	 * counted against the 2,500-word cap.
	 */
	private const RECOGNISED = array(
		'installation',
		'frequently asked questions',
		'faq',
		'screenshots',
		'changelog',
		'upgrade notice',
	);

	/**
	 * Stay this far under WordPress.org's hard 2,500-word cap, so routine edits
	 * have room before the listing would be truncated again.
	 */
	private const LIMIT = 2300;

	public function test_description_plus_folded_sections_stay_under_the_limit() {
		$readme = (string) file_get_contents( dirname( __DIR__, 2 ) . '/readme.txt' );

		// Split on the "== Section ==" headings (two equals, not the three-equals
		// plugin header and not the single-equals changelog/FAQ sub-headings).
		$parts  = preg_split( '/^== (.+?) ==\s*$/m', $readme, -1, PREG_SPLIT_DELIM_CAPTURE );
		$folded = '';
		for ( $i = 1; $i < count( $parts ); $i += 2 ) {
			$title = strtolower( trim( $parts[ $i ] ) );
			$body  = $parts[ $i + 1 ] ?? '';
			if ( 'description' === $title || ! in_array( $title, self::RECOGNISED, true ) ) {
				$folded .= "\n" . $body;
			}
		}

		$words = preg_split( '/\s+/u', trim( $folded ), -1, PREG_SPLIT_NO_EMPTY );
		$count = count( $words );

		$this->assertLessThanOrEqual(
			self::LIMIT,
			$count,
			sprintf(
				'The Description plus the sections WordPress.org folds into it (Privacy, External services, '
				. 'Credits) is %d words. WordPress.org counts these together and truncates the listing over '
				. '2,500 words. Trim the Description to stay at or under %d.',
				$count,
				self::LIMIT
			)
		);
	}
}
