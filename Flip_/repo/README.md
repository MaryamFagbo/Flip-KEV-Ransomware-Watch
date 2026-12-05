# Flip: can we see CISA's ransomware label changes coming?

Hi, I'm Maryam Modupe Fagbo, a computer science student at Najran University. This is my final project for the machine learning workshop at my university. We worked in Google Colab with scikit-learn, and I built this project using what we were taught there.

- Demo video (5 min): https://drive.google.com/file/d/1K5nqvF-c5pgyWzA6zZHPrtlMujk3VdGP/view?usp=drive_link
- Run the notebook in Colab: https://colab.research.google.com/drive/1tKXNSHxNXbYwt6LhRSxd15sY-LZo7FYz?usp=sharing

## The problem, in simple words

CISA (the US cyber agency) keeps a list of security holes that hackers are really using right now. It's called the KEV catalog. Every entry has a tag that says whether ransomware gangs use that hole: `Known` or `Unknown`. Most say `Unknown`.

The tag doesn't stay the same. Later, CISA quietly changes some entries from `Unknown` to `Known`, and it doesn't announce it. People who fix these holes have thousands of them and no time, so an `Unknown` entry sits at the bottom of the pile until the day it flips. By then it's late.

So my question is: at the start of a month, can I guess which `Unknown` entries will flip in the next 90 days? And can a model do better than a simple one-line rule?

I picked this because I couldn't find a ready dataset of these changes. So I built one. CISA's repo on GitHub saves every change to the catalog, and I went through all 339 saved versions and found 115 flips. My count for 2025 is 59, which matches the number [GreyNoise published](https://www.greynoise.io/blog/unmasking-cisas-hidden-kev-ransomware-updates) for 2025. The other 56 are from 2026.

## What I got

I'll be honest about this part, because the numbers are small.

- Flips come in bursts. The three busiest months hold 48 of the 115 flips.
- In cross-validation, both models clearly beat a constant guess and the one-line rule.
- When I tested on future months, the model and the rule couldn't be told apart (the confidence intervals include 0).
- On the final test set, scored once: ROC-AUC 0.69 (95% CI 0.56 to 0.80), and the top 10% of the list holds 26% of the flips (CI 8% to 45%). The one-line rule also gets 26%.

So the signal is real but small, and I haven't shown that the model beats the simple rule "this vendor already has ransomware-linked entries". The test set only has 61 positive rows from 24 vulnerabilities, so every number has a wide margin.

## What I learned in the workshop and where it is in my code

The notebook goes top to bottom. These are the workshop steps and the section of the notebook where I used each one.

- Start with a clear question and check the data (missing values, class balance): section 1.
- Split into train and test (80/20, `random_state=42`) before any preparation, so nothing leaks from the test set: section 3. I split by vulnerability with `GroupShuffleSplit`, because the same vulnerability appears in many months.
- Put all the preparation inside a `Pipeline` so it only learns from the training part: section 4. It fills missing CWE codes, runs TF-IDF on the text, one-hot encodes the vendor and scales the numbers.
- Compare a baseline and two models with 5-fold cross-validation: section 5. My baselines are a constant guess and a one-line rule. The models are logistic regression and random forest.
- Pick the model by a rule I set before touching the test data, then use the test set once: section 7.
- Say what the model can't do: the last section lists the limitations.

I added a few things on top of that. Section 6 trains on the past and checks on the future. Section 10 is the "Flip Radar": you type a CVE and it shows its risk rank among the 1,449 entries that are still `Unknown`.

## Files

- `ML_Project_Flip-KEV-Ransomware_MaryamFagbo.ipynb` is the full notebook. The two data files are embedded inside it, so it also runs in Colab with nothing to upload. It takes a few minutes to run top to bottom. The outputs here are cleared, so open the Colab link above to see them.
- `data/kev_events.csv` has, for each entry, when it first appeared, its flag then, and the date it flipped.
- `data/kev_snapshot.csv` is the catalog as of the commit written in `data/SOURCE.txt`.
- `scripts/extract_kev_history.py` rebuilds `kev_events.csv` from a clone of `cisagov/kev-data`.

## Run it yourself

```bash
pip install -r requirements.txt
jupyter notebook ML_Project_Flip-KEV-Ransomware_MaryamFagbo.ipynb
# optional: rebuild the derived data
git clone https://github.com/cisagov/kev-data kev-data
python scripts/extract_kev_history.py kev-data data
```

## Limitations

- Only 115 flips in about two years.
- The final split is by vulnerability but not by time, so some training rows come from later months than test rows.
- Flips look like they come in batches, and none of my features captures that. This is a guess.
- `Known` only means CISA recorded ransomware use. That can lag behind reality.
- This forecasts a label change. It doesn't tell you whether you will be attacked.

## Data

The data comes from [CISA's KEV catalog](https://github.com/cisagov/kev-data), released under CC0 (public domain).
